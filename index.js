// ============================================
// UPDATES NEWS API - PRODUCTION v2.0
// ============================================

require('dotenv').config();

const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const rateLimit  = require('express-rate-limit');
const compression = require('compression');
const crypto     = require('crypto');

const app  = express();
const PORT = process.env.PORT || 3000;

// ============================================
// CONSTANTS
// ============================================
const CACHE_DURATION  = parseInt(process.env.CACHE_DURATION  || '', 10) || 30 * 60 * 1000;
const MAX_CACHE_SIZE  = parseInt(process.env.MAX_CACHE_SIZE  || '', 10) || 3000;
const SEEN_ARTICLE_TTL = 60 * 60 * 1000;  // 1 hour
const HOME_LIMIT      = 10;
const QUICK_LIMIT     = 100;
const SHUTDOWN_TIMEOUT = 10000;            // force-kill after 10s

// Allowlist of domains this backend is allowed to call.
const ALLOWED_API_HOSTS = new Set([
  'newsapi.org',
  'gnews.io',
  'newsdata.io',
  'api.currentsapi.services',
  'api.worldnewsapi.com'
]);

// ============================================
// CACHE
// ============================================
const newsCache         = new Map();
const seenArticlesGlobal = new Map(); // hash -> timestamp

// ============================================
// SSRF GUARD
// ============================================
function assertSafeUrl(url) {
  let parsed;
  try { parsed = new URL(url); } catch {
    throw new Error(`Invalid URL: ${url}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Only HTTPS outbound calls allowed. Got: ${parsed.protocol}`);
  }
  if (!ALLOWED_API_HOSTS.has(parsed.hostname)) {
    throw new Error(`Blocked outbound call to unlisted host: ${parsed.hostname}`);
  }
}

// ============================================
// ARTICLE OUTPUT SANITIZER
// ============================================
function sanitizeString(val) {
  if (typeof val !== 'string') return val;
  return val
    .replace(/&/g,  '&amp;')
    .replace(/</g,  '&lt;')
    .replace(/>/g,  '&gt;')
    .replace(/"/g,  '&quot;')
    .replace(/'/g,  '&#39;')
    .replace(/javascript:/gi, '')
    .replace(/on\w+\s*=/gi,   '');
}

function sanitizeArticle(a) {
  if (!a || typeof a !== 'object') return a;
  return {
    title:       sanitizeString(a.title),
    description: sanitizeString(a.description),
    url:         typeof a.url === 'string' && /^https:\/\//i.test(a.url)         ? a.url         : '#',
    urlToImage:  typeof a.urlToImage === 'string' && /^https:\/\//i.test(a.urlToImage) ? a.urlToImage : null,
    source:      a.source && typeof a.source === 'object'
                   ? { name: sanitizeString(a.source.name) }
                   : { name: sanitizeString(String(a.source || 'Unknown')) },
    publishedAt: a.publishedAt || a.date || null,
    ...(a.img  ? { img:  typeof a.img  === 'string' && /^https:\/\//i.test(a.img)  ? a.img  : null } : {}),
    ...(a.link ? { link: a.link } : {}),
  };
}

function sanitizeArticles(articles) {
  return Array.isArray(articles) ? articles.map(sanitizeArticle) : [];
}

// ============================================
// DEDUP
// ============================================
function createArticleHash(article) {
  const title  = (article.title || '').toLowerCase().trim().slice(0, 80);
  const url    = (article.url   || article.link || '').toLowerCase().trim();
  const domain = url.split('/')[2] || '';
  return crypto.createHash('md5').update(`${title}_${domain}`).digest('hex');
}

function dedupLocal(articles) {
  const seen = new Set();
  return articles.filter(a => {
    if (!a.title || (!a.url && !a.link)) return false;
    const hash = createArticleHash(a);
    if (seen.has(hash)) return false;
    seen.add(hash);
    return true;
  });
}

function dedupAndRegister(articles) {
  const seen = new Set();
  const now  = Date.now();
  return articles.filter(a => {
    if (!a.title || (!a.url && !a.link)) return false;
    const hash        = createArticleHash(a);
    const globalEntry = seenArticlesGlobal.get(hash);
    if (globalEntry && now - globalEntry < SEEN_ARTICLE_TTL) return false;
    if (seen.has(hash)) return false;
    seen.add(hash);
    seenArticlesGlobal.set(hash, now);
    return true;
  });
}

// ============================================
// CACHE MANAGEMENT
// ============================================
// Bug5 fix: newsCache eviction now uses MAX_CACHE_SIZE (was hardcoded 150/75)
const NEWS_CACHE_MAX  = Math.max(50, Math.floor(MAX_CACHE_SIZE / 20));
const NEWS_CACHE_TRIM = Math.floor(NEWS_CACHE_MAX / 2);

function cleanOldCache() {
  const now = Date.now();

  for (const [hash, ts] of seenArticlesGlobal.entries()) {
    if (now - ts > SEEN_ARTICLE_TTL) seenArticlesGlobal.delete(hash);
  }

  if (seenArticlesGlobal.size > MAX_CACHE_SIZE) {
    const sorted   = Array.from(seenArticlesGlobal.entries()).sort((a, b) => a[1] - b[1]);
    const toDelete = sorted.slice(0, seenArticlesGlobal.size - Math.floor(MAX_CACHE_SIZE / 2));
    for (const [hash] of toDelete) seenArticlesGlobal.delete(hash);
  }

  if (newsCache.size > NEWS_CACHE_MAX) {
    const entries = Array.from(newsCache.entries()).sort((a, b) => b[1].timestamp - a[1].timestamp);
    newsCache.clear();
    entries.slice(0, NEWS_CACHE_TRIM).forEach(([k, v]) => newsCache.set(k, v));
  }
}
setInterval(cleanOldCache, 10 * 60 * 1000).unref();

// ============================================
// SECURITY MIDDLEWARE — Helmet (tightened CSP)
// ============================================
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc:  ["'self'"],
        styleSrc:    ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        scriptSrc:   ["'self'", "'unsafe-inline'"],
        imgSrc:      ["'self'", 'data:', 'https:'],
        connectSrc:  ["'self'", 'https:'],
        fontSrc:     ["'self'", 'https://fonts.gstatic.com', 'data:'],
        objectSrc:   ["'none'"],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
  })
);

// ============================================
// CORS
// Allows:
//   - Your Netlify frontend (hardcoded + env override)
//   - *.netlify.app subdomains (preview deploys)
//   - *.github.io pages
//   - localhost for development
// ============================================
const NETLIFY_ORIGIN = process.env.NETLIFY_URL || 'https://trusted-news-updates.netlify.app';

const EXTRA_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(o => o.trim())
  .filter(Boolean);

function isOriginAllowed(origin) {
  if (!origin) return true;
  // Your Netlify frontend
  if (origin === NETLIFY_ORIGIN) return true;
  // Any *.netlify.app subdomain (handles preview deploys too)
  if (/^https:\/\/[a-zA-Z0-9_-]+\.netlify\.app$/.test(origin)) return true;
  // GitHub Pages
  if (/^https:\/\/[a-zA-Z0-9_-]+\.github\.io$/.test(origin)) return true;
  // Localhost for development
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return true;
  // Extra origins from env
  if (EXTRA_ORIGINS.includes(origin)) return true;
  return false;
}

const corsOptions = {
  origin(origin, cb) {
    if (isOriginAllowed(origin)) return cb(null, true);
    const err = new Error('CORS policy: Origin not allowed');
    err.status = 403;
    return cb(err, false);
  },
  credentials: true,
  methods: ['GET', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With', 'Accept']
};

app.use(cors(corsOptions));
app.options('*', cors(corsOptions));

// ============================================
// RATE LIMITERS
// ============================================
const globalLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW || '', 10) || 15 * 60 * 1000,
  max:      parseInt(process.env.RATE_LIMIT_MAX    || '', 10) || 3000,
  message:  { error: 'Too many requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders:   false,
  keyGenerator: req =>
    (req.headers['x-forwarded-for'] || '').toString().split(',')[0].trim() ||
    req.headers['x-real-ip'] ||
    req.ip
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 200,
  message: { error: 'Too many API requests. Slow down.' }
});

const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  message: { error: 'Too many search requests. Slow down.' }
});

// ============================================
// BODY PARSING + INPUT SANITIZATION
// ============================================
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

app.use((req, _res, next) => {
  const sanitizeInput = obj => {
    if (!obj || typeof obj !== 'object') return;
    for (const key of Object.keys(obj)) {
      if (key.startsWith('$') || key.includes('__proto__') || key.includes('constructor')) {
        delete obj[key];
        continue;
      }
      const val = obj[key];
      if (typeof val === 'string') {
        obj[key] = val
          .replace(/[<>]/g, '')
          .replace(/javascript:/gi, '')
          .replace(/on\w+=/gi, '');
      } else if (typeof val === 'object') {
        sanitizeInput(val);
      }
    }
  };
  sanitizeInput(req.body);
  sanitizeInput(req.query);
  sanitizeInput(req.params);
  next();
});

app.use(compression({ level: 6, threshold: 1024 }));

// ============================================
// RESPONSE HARDENING MIDDLEWARE
// ============================================
app.use((_req, res, next) => {
  res.locals._startTime = Date.now();
  next();
});

app.use((req, res, next) => {
  const orig = res.json.bind(res);
  // Bug6 fix: wrapped orig(body) in try/catch to handle circular JSON or serialization errors
  res.json = (body) => {
    try {
      res.setHeader('X-Response-Time', `${Date.now() - (res.locals._startTime || Date.now())}ms`);
      // Public news data can be safely cached for a short period.
      // Private/sensitive endpoints should override this per-route if needed.
      const isSearchOrHealth = req.path === '/health' || req.path.startsWith('/api/search');
      res.setHeader('Cache-Control', isSearchOrHealth ? 'no-store' : 'public, max-age=300, stale-while-revalidate=600');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return orig(body);
    } catch (err) {
      console.error('[res.json error]', err.message);
      return orig({ error: 'Response serialization failed' });
    }
  };
  next();
});

app.use((_req, res, next) => {
  res.removeHeader('X-Powered-By');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
});

// Privacy-safe request logging
app.use((req, _res, next) => {
  const ipRaw =
    (req.headers['x-forwarded-for'] || '').toString().split(',')[0].trim() ||
    req.headers['x-real-ip'] ||
    req.ip;
  const ip = typeof ipRaw === 'string' && ipRaw.includes('.')
    ? ipRaw.slice(0, ipRaw.lastIndexOf('.')) + '.xxx'
    : ipRaw;
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path} - IP: ${ip}`);
  next();
});

// ============================================
// API KEYS
// ============================================
const API_KEYS = {
  newsapi:   process.env.NEWSAPI_KEY   || '',
  newsdata:  process.env.NEWSDATA_KEY  || '',
  gnews:     process.env.GNEWS_KEY     || '',
  currents:  process.env.CURRENTS_KEY  || '',
  worldnews: process.env.WORLDNEWS_KEY || ''
};

const missingKeys = Object.entries(API_KEYS)
  .filter(([, v]) => !v || v.length < 8)
  .map(([k]) => k.toUpperCase());
if (missingKeys.length) {
  console.warn('WARNING: Missing/short API keys:', missingKeys.join(', '));
}

// ============================================
// INPUT VALIDATION
// ============================================
function validateInput(country, language) {
  const validCountries = [
    'in','us','gb','ca','au','de','fr','es',
    'jp','cn','br','mx','it','ru','kr','sa','ae'
  ];
  const validLanguages = [
    'en','hi','es','fr','de','ja','zh','ar','pt','ru','it','ko'
  ];
  const c = String(country  || 'in').toLowerCase().trim().slice(0, 2).replace(/[^a-z]/g, '');
  const l = String(language || 'en').toLowerCase().trim().slice(0, 2).replace(/[^a-z]/g, '');
  return {
    country:  validCountries.includes(c) ? c : 'in',
    language: validLanguages.includes(l) ? l : 'en'
  };
}

function validateSearchQuery(q) {
  if (!q || typeof q !== 'string') return '';
  return q
    .trim()
    .replace(/[<>]/g, '')
    .replace(/javascript:/gi, '')
    .replace(/on\w+=/gi, '')
    .slice(0, 120);
}

// ============================================
// FETCH WITH TIMEOUT + RETRIES + SSRF GUARD
// ============================================
async function fetchWithTimeout(url, timeout = 15000, retries = 2) {
  assertSafeUrl(url);
  let lastError;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { 'User-Agent': 'UpdatesNewsBackend/2.0', Accept: 'application/json' }
      });
      clearTimeout(timer);
      return res;
    } catch (err) {
      clearTimeout(timer);
      lastError = err;
      if (attempt < retries) {
        await new Promise(r => setTimeout(r, 500 * Math.pow(2, attempt)));
      }
    }
  }
  throw lastError;
}

// ============================================
// PARALLEL FETCH FROM ALL APIS
// ============================================
async function fetchAllAPIs(country, language) {
  const apis = [
    {
      name: 'newsapi',
      url: `https://newsapi.org/v2/top-headlines?country=${country}&language=${language}&apiKey=${API_KEYS.newsapi}&pageSize=100`,
      transform: d => d.articles || []
    },
    {
      name: 'gnews',
      url: `https://gnews.io/api/v4/top-headlines?country=${country}&lang=${language}&apikey=${API_KEYS.gnews}&max=100`,
      transform: d => d.articles || []
    },
    {
      name: 'newsdata',
      url: `https://newsdata.io/api/1/news?apikey=${API_KEYS.newsdata}&country=${country}&language=${language}`,
      transform: d =>
        (d.results || []).map(r => ({
          title: r.title, description: r.description,
          url: r.link, urlToImage: r.image_url,
          source: { name: r.source_id || 'NewsData' }, publishedAt: r.pubDate
        }))
    },
    {
      name: 'currents',
      url: `https://api.currentsapi.services/v1/latest-news?apiKey=${API_KEYS.currents}&language=${language}&country=${country}`,
      transform: d =>
        (d.news || []).map(n => ({
          title: n.title, description: n.description,
          url: n.url, urlToImage: n.image,
          source: { name: n.author || 'Currents' }, publishedAt: n.published
        }))
    },
    {
      name: 'worldnews',
      url: `https://api.worldnewsapi.com/search-news?language=${language}&source-country=${country}&number=100&api-key=${API_KEYS.worldnews}`,
      transform: d =>
        (d.news || []).map(n => ({
          title: n.title, description: n.text || n.summary,
          url: n.url, urlToImage: n.image,
          source: { name: n.author || 'WorldNews' }, publishedAt: n.publish_date
        }))
    }
  ];

  const results = await Promise.allSettled(
    apis.map(async api => {
      try {
        const res      = await fetchWithTimeout(api.url);
        if (!res.ok) throw new Error(`${api.name}: HTTP ${res.status}`);
        const data     = await res.json();
        const articles = api.transform(data);
        console.log(`[OK] ${api.name}: ${articles.length} articles`);
        return { name: api.name, articles };
      } catch (err) {
        console.error(`[FAIL] ${api.name}:`, err.message);
        return { name: api.name, articles: [] };
      }
    })
  );

  let all = [];
  for (const r of results) {
    if (r.status === 'fulfilled' && Array.isArray(r.value.articles)) {
      all = all.concat(r.value.articles);
    }
  }
  console.log(`Total before dedup: ${all.length}`);
  return all;
}

// ============================================
// ROOT + HEALTH
// ============================================
app.get('/', (_req, res) => {
  res.json({
    status: 'online',
    message: 'Updates News API - Backend v2.0',
    version: '2.0.0',
    timestamp: new Date().toISOString()
  });
});

app.get('/health', (_req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: Math.floor(process.uptime()),
    cache: { size: newsCache.size, uniqueArticles: seenArticlesGlobal.size }
  });
});

// ============================================
// /api/all — all sources combined
// ============================================
app.get('/api/all', globalLimiter, apiLimiter, async (req, res) => {
  const { country, language } = validateInput(req.query.country, req.query.language);
  const cacheKey = `all_${country}_${language}`;

  try {
    const cached = newsCache.get(cacheKey);
    if (cached && Date.now() - cached.timestamp < CACHE_DURATION) {
      return res.json(cached.data);
    }

    let articles = await fetchAllAPIs(country, language);
    articles = dedupAndRegister(articles);
    articles = sanitizeArticles(articles);
    articles.sort((a, b) => new Date(b.publishedAt || 0) - new Date(a.publishedAt || 0));

    console.log(`/api/all returning ${articles.length} articles`);

    const payload = {
      status: 'ok',
      totalResults: articles.length,
      home:  articles.slice(0, HOME_LIMIT),
      quick: articles.slice(HOME_LIMIT, HOME_LIMIT + QUICK_LIMIT),
      language
    };

    newsCache.set(cacheKey, { data: payload, timestamp: Date.now() });
    res.json(payload);
  } catch (err) {
    console.error('ALL APIs Error:', err.message);
    const cached = newsCache.get(cacheKey);
    if (cached) return res.json(cached.data);
    res.status(500).json({ error: 'Failed to fetch news' });
  }
});

// ============================================
// INDIVIDUAL ENDPOINT HELPER
// ============================================
async function handleSingleAPI(req, res, key, buildUrl, transformRaw) {
  const { country, language } = validateInput(req.query.country, req.query.language);
  const cacheKey = `${key}_${country}_${language}`;

  try {
    const cached = newsCache.get(cacheKey);
    if (cached && Date.now() - cached.timestamp < CACHE_DURATION) {
      return res.json(cached.data);
    }

    const url  = buildUrl(country, language);
    const resp = await fetchWithTimeout(url);
    if (!resp.ok) throw new Error(`${key}: HTTP ${resp.status}`);
    const data = await resp.json();

    let articles = transformRaw(data);
    articles = dedupLocal(articles);
    articles = sanitizeArticles(articles);

    const payload = {
      status: 'ok',
      totalResults: articles.length,
      home:  articles.slice(0, HOME_LIMIT),
      quick: articles.slice(HOME_LIMIT, HOME_LIMIT + QUICK_LIMIT),
      language
    };

    newsCache.set(cacheKey, { data: payload, timestamp: Date.now() });
    res.json(payload);
  } catch (err) {
    console.error(`${key} Error:`, err.message);
    const cached = newsCache.get(cacheKey);
    if (cached) return res.json(cached.data);
    res.status(500).json({ error: `Failed to fetch from ${key}` });
  }
}

// NewsAPI
app.get('/api/newsapi', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(req, res, 'newsapi',
    (c, l) => `https://newsapi.org/v2/top-headlines?country=${c}&language=${l}&apiKey=${API_KEYS.newsapi}&pageSize=100`,
    d => d.articles || []
  )
);

// GNews — Bug2 fix: use local variable instead of mutating req.query
app.get('/api/gnews', globalLimiter, apiLimiter, (req, res) => {
  const lang = req.query.lang || req.query.language;
  return handleSingleAPI(
    { ...req, query: { ...req.query, language: lang } },
    res, 'gnews',
    (c, l) => `https://gnews.io/api/v4/top-headlines?country=${c}&lang=${l}&apikey=${API_KEYS.gnews}&max=100`,
    d => d.articles || []
  );
});

// NewsData
app.get('/api/newsdata', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(req, res, 'newsdata',
    (c, l) => `https://newsdata.io/api/1/news?apikey=${API_KEYS.newsdata}&country=${c}&language=${l}`,
    d => (d.results || []).map(r => ({
      title: r.title, description: r.description,
      url: r.link, urlToImage: r.image_url,
      source: { name: r.source_id || 'NewsData' }, publishedAt: r.pubDate
    }))
  )
);

// Currents
app.get('/api/currents', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(req, res, 'currents',
    (c, l) => `https://api.currentsapi.services/v1/latest-news?apiKey=${API_KEYS.currents}&language=${l}&country=${c}`,
    d => (d.news || []).map(n => ({
      title: n.title, description: n.description,
      url: n.url, urlToImage: n.image,
      source: { name: n.author || 'Currents' }, publishedAt: n.published
    }))
  )
);

// WorldNews
app.get('/api/worldnews', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(req, res, 'worldnews',
    (c, l) => `https://api.worldnewsapi.com/search-news?language=${l}&source-country=${c}&number=100&api-key=${API_KEYS.worldnews}`,
    d => (d.news || []).map(n => ({
      title: n.title, description: n.text || n.summary,
      url: n.url, urlToImage: n.image,
      source: { name: n.author || 'WorldNews' }, publishedAt: n.publish_date
    }))
  )
);

// ============================================
// SEARCH
// ============================================
app.get('/api/search', globalLimiter, searchLimiter, async (req, res) => {
  const query    = validateSearchQuery(req.query.q);
  const { language } = validateInput('in', req.query.language);

  if (!query || query.length < 3) {
    return res.status(400).json({ error: 'Search query must be at least 3 characters' });
  }

  const cacheKey = `search_${query}_${language}`;

  try {
    const cached = newsCache.get(cacheKey);
    if (cached && Date.now() - cached.timestamp < CACHE_DURATION) {
      return res.json(cached.data);
    }

    const tasks = [
      fetchWithTimeout(`https://newsapi.org/v2/everything?q=${encodeURIComponent(query)}&language=${language}&apiKey=${API_KEYS.newsapi}&pageSize=50&sortBy=relevancy`)
        .then(r => r.json()).then(d => d.articles || []).catch(() => []),

      fetchWithTimeout(`https://gnews.io/api/v4/search?q=${encodeURIComponent(query)}&lang=${language}&apikey=${API_KEYS.gnews}&max=50`)
        .then(r => r.json()).then(d => d.articles || []).catch(() => []),

      fetchWithTimeout(`https://newsdata.io/api/1/news?apikey=${API_KEYS.newsdata}&q=${encodeURIComponent(query)}&language=${language}`)
        .then(r => r.json())
        .then(d => (d.results || []).map(r => ({
          title: r.title, description: r.description,
          url: r.link, urlToImage: r.image_url,
          source: { name: r.source_id }, publishedAt: r.pubDate
        })))
        .catch(() => [])
    ];

    const results = await Promise.all(tasks);
    let all = results.flat();
    all = dedupLocal(all);
    all = sanitizeArticles(all);

    const payload = {
      status: 'ok',
      totalResults: all.length,
      articles: all.slice(0, 50),
      language,
      query
    };

    newsCache.set(cacheKey, { data: payload, timestamp: Date.now() });
    res.json(payload);
  } catch (err) {
    console.error('Search Error:', err.message);
    res.status(500).json({ error: 'Search failed' });
  }
});

// ============================================
// 404 + ERROR HANDLERS
// ============================================
app.use((req, res) => {
  res.status(404).json({
    error: 'Endpoint not found',
    path: req.path,
    timestamp: new Date().toISOString()
  });
});

app.use((err, req, res, _next) => {
  console.error('[ERROR]', {
    message: err.message,
    path:    req.path,
    method:  req.method,
    stack:   process.env.NODE_ENV === 'development' ? err.stack : undefined
  });
  res.status(err.status || 500).json({
    error:     err.message || 'Internal server error',
    timestamp: new Date().toISOString(),
    requestId: crypto.randomBytes(8).toString('hex')
  });
});

// ============================================
// PROCESS-LEVEL SAFETY NETS
// ============================================
process.on('uncaughtException', (err) => {
  console.error('[FATAL] uncaughtException:', err.message, err.stack);
});

process.on('unhandledRejection', (reason) => {
  console.error('[FATAL] unhandledRejection:', reason);
});

// ============================================
// GRACEFUL SHUTDOWN
// ============================================
let server;

function gracefulShutdown(signal) {
  console.log(`${signal}: shutting down gracefully`);
  const forceKill = setTimeout(() => {
    console.error('Shutdown timed out — forcing exit');
    process.exit(1);
  }, SHUTDOWN_TIMEOUT);
  forceKill.unref();

  if (server) {
    server.close(() => {
      newsCache.clear();
      seenArticlesGlobal.clear();
      clearTimeout(forceKill);
      process.exit(0);
    });
  } else {
    process.exit(0);
  }
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT',  () => gracefulShutdown('SIGINT'));

// ============================================
// START
// ============================================
server = app.listen(PORT, () => {
  console.log(`Updates News API v2.0 listening on port ${PORT}`);
});

module.exports = app;
