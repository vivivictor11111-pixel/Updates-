// ============================================
// UPDATES NEWS AGGREGATOR  v1.0
// ============================================

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const compression = require('compression');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Render.com (and most single-hop PaaS platforms — Cloudflare + Render's own
// load balancer counts as one hop from Express's perspective) sits in front
// of this app. Without this, req.ip returns the load balancer's internal IP
// for every request (rate limiting becomes effectively global/broken), AND
// any custom code that reads req.headers['x-forwarded-for'] directly is
// reading a value clients can freely spoof — which is exactly what the old
// rate-limiter keyGenerator below was doing. Setting trust proxy to 1 tells
// Express to trust exactly one hop of X-Forwarded-For and populate req.ip
// with the real client address, verified through Express's own proxy-addr
// logic rather than trusting the raw header ourselves.
// Configurable via env in case the proxy topology changes (e.g. adding a CDN
// in front of Render, which would make this 2 hops instead of 1).
app.set('trust proxy', parseInt(process.env.TRUST_PROXY_HOPS || '', 10) || 1);

// ============================================
// CONSTANTS
// ============================================
const CACHE_DURATION = parseInt(process.env.CACHE_DURATION || '', 10) || 30 * 60 * 1000;
const MAX_CACHE_SIZE = parseInt(process.env.MAX_CACHE_SIZE || '', 10) || 3000;
const SEEN_ARTICLE_TTL = 60 * 60 * 1000; // 1 hour
const HOME_LIMIT = 10;
const QUICK_LIMIT = 100;
const SHUTDOWN_TIMEOUT = 10000; // force-kill after 10s
const REQUIRE_BROWSER_ORIGIN = String(process.env.REQUIRE_BROWSER_ORIGIN || '').toLowerCase() === 'true';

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
const newsCache = new Map();
const seenArticlesGlobal = new Map(); // hash -> timestamp

// ============================================
// SSRF GUARD
// ============================================
function assertSafeUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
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

// Decodes the small set of HTML entities that news APIs commonly send
// PRE-ENCODED at the source (NewsData/WorldNews have both been observed doing
// this — e.g. a title arrives as "&#039;Taliban&#039; style" rather than the
// literal apostrophe). Without this decode step first, sanitizeString()'s own
// encoding pass below turns "&#039;" into "&amp;#039;" — a visible double-
// encoding bug the frontend has to work around. This list intentionally covers
// only named/numeric entities, not a full HTML entity table, since backend
// code has no DOM to lean on the way the browser-side fix does.
function decodePreEncodedEntities(val) {
  if (typeof val !== 'string' || !val) return '';
  return val
    .replace(/&amp;/g, '&')
    .replace(/&#0*39;|&#x27;|&apos;/gi, "'")
    .replace(/&#0*34;|&#x22;|&quot;/gi, '"')
    .replace(/&#0*60;|&#x3c;|&lt;/gi, '<')
    .replace(/&#0*62;|&#x3e;|&gt;/gi, '>')
    .replace(/&nbsp;/gi, ' ');
}

// Encodes plain text for safe transport as JSON that the frontend will later
// inject via innerHTML. Must run exactly ONCE, on already-decoded text — this
// is the backend's XSS boundary, so the encoding step itself is not optional,
// only the double-application of it was the bug.
function sanitizeString(val) {
  if (typeof val !== 'string') return '';
  const decoded = decodePreEncodedEntities(val);
  return decoded
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/javascript:/gi, '')
    .replace(/on\w+\s*=/gi, '')
    .trim();
}

function safeHttpsUrl(val, fallback = null) {
  return typeof val === 'string' && /^https:\/\//i.test(val.trim()) ? val.trim() : fallback;
}

// Detects if a string is a raw JSON blob (e.g. NewsData returns description as
// a stringified object for some live-score articles like cricket match updates).
// These must never reach the frontend as article text.
//
// Also catches TRUNCATED JSON blobs — e.g. a description cut off mid-object
// like '{"_id":"6a449aaed9...' with no closing brace. The original strict
// startsWith+endsWith check missed these because truncation removes the
// closing character. This is a real gap confirmed against a live example.
//
// Also catches the HTML-entity-ENCODED form of the same problem, e.g.
// '{&quot;_id&quot;:&quot;6a449aaed9&quot;,...' — some feeds hand us JSON
// that already went through an encoding pass upstream, so we check for both
// shapes rather than assuming this always runs after decodePreEncodedEntities.
function isJsonLike(val) {
  if (typeof val !== 'string') return false;
  const t = val.trim();
  if (!t) return false;
  if ((t.startsWith('{') && t.endsWith('}')) ||
      (t.startsWith('[') && t.endsWith(']'))) return true;
  const head = t.slice(0, 160);
  // Plain-JSON key:value fragment near the start (handles truncation)
  if (/^[{\[]/.test(t) && /"[a-zA-Z_]+"\s*:\s*"/.test(head)) return true;
  // Entity-encoded JSON key:value fragment near the start
  if (/^(\{|&quot;\{|\[)/.test(t) && /&quot;[a-zA-Z_]+&quot;\s*:\s*&quot;/.test(head)) return true;
  // Common structural field names seen in the leaked NewsData/WorldNews blobs,
  // as a final catch-all regardless of position in the string.
  if (/"_id"\s*:|&quot;_id&quot;\s*:|"slug"\s*:|&quot;slug&quot;\s*:/.test(t)) return true;
  return false;
}

// Strips HTML tags from description text.
// WorldNews sends n.text as raw HTML (e.g. <p>...</p> <a href=...>).
// We want plain text only — never HTML markup in article descriptions.
//
// Also handles the case where a source truncates/malforms a tag so only the
// entity-encoded closing bracket survives (e.g. "p&gt;Bengaluru..." instead of
// "<p>Bengaluru..." — the leading "<" was lost upstream before we ever see it).
// Decoding entities first lets the normal tag-stripping regex catch it.
function stripHtml(val) {
  if (typeof val !== 'string') return '';
  const decoded = decodePreEncodedEntities(val);
  let cleaned = decoded
    .replace(/<[^>]*>/g, ' ')   // remove all well-formed HTML tags
    .replace(/\s{2,}/g, ' ')
    .trim();
  // Fragment left over from a source-side dropped "<" (e.g. "p>Bengaluru").
  // Only strip at the very start, for common block tag names, so legitimate
  // sentences starting with those letters are never touched.
  cleaned = cleaned.replace(/^(p|div|span|br|li|ul|ol|strong|em|b|i)>\s*/i, '');
  return cleaned.trim();
}

function sanitizeArticle(a) {
  if (!a || typeof a !== 'object') return null;

  const rawTitle = typeof a.title === 'string' ? a.title : '';
  const rawDesc  = typeof a.description === 'string' ? a.description : '';

  // If the title itself is a JSON blob, the article is malformed — drop it entirely.
  // This covers live-score "articles" from NewsData that are really data objects.
  if (isJsonLike(rawTitle)) return null;

  // For description: strip HTML first (WorldNews), then reject if still JSON-like.
  // Truncate to 500 chars — longer text is never useful as a card summary.
  const cleanDesc = isJsonLike(rawDesc)
    ? ''
    : stripHtml(rawDesc).slice(0, 500);

  const sourceName = a.source && typeof a.source === 'object'
    ? sanitizeString(a.source.name)
    : sanitizeString(String(a.source || 'Unknown'));

  return {
    title:       sanitizeString(rawTitle),
    description: sanitizeString(cleanDesc),
    url:         safeHttpsUrl(a.url, '#'),
    urlToImage:  safeHttpsUrl(a.urlToImage, null),
    source:      { name: sourceName || 'Unknown' },
    publishedAt: typeof (a.publishedAt || a.date) === 'string' ? (a.publishedAt || a.date) : null,
    ...(a.img  ? { img:  safeHttpsUrl(a.img,  null) } : {}),
    ...(a.link ? { link: safeHttpsUrl(a.link, '#')  } : {})
  };
}

function sanitizeArticles(articles) {
  return Array.isArray(articles)
    ? articles.map(sanitizeArticle).filter(Boolean)
    : [];
}

// ============================================
// DEDUP
// ============================================
function createArticleHash(article) {
  const title = String(article.title || '').toLowerCase().trim().slice(0, 80);
  const url = String(article.url || article.link || '').toLowerCase().trim();
  let domain = '';

  try {
    domain = url ? new URL(url).hostname : '';
  } catch {
    domain = url.split('/')[2] || '';
  }

  return crypto.createHash('md5').update(`${title}_${domain}`).digest('hex');
}

function dedupLocal(articles) {
  const seen = new Set();
  return articles.filter(a => {
    if (!a || !a.title || (!a.url && !a.link)) return false;
    const hash = createArticleHash(a);
    if (seen.has(hash)) return false;
    seen.add(hash);
    return true;
  });
}

function trimSeenArticlesGlobalIfNeeded() {
  if (seenArticlesGlobal.size <= MAX_CACHE_SIZE) return;
  const sorted = Array.from(seenArticlesGlobal.entries()).sort((a, b) => a[1] - b[1]);
  const toDelete = sorted.slice(0, seenArticlesGlobal.size - Math.floor(MAX_CACHE_SIZE / 2));
  for (const [hash] of toDelete) seenArticlesGlobal.delete(hash);
}

function dedupAndRegister(articles) {
  const seen = new Set();
  const now = Date.now();

  return articles.filter(a => {
    if (!a || !a.title || (!a.url && !a.link)) return false;
    const hash = createArticleHash(a);
    const globalEntry = seenArticlesGlobal.get(hash);
    if (globalEntry && now - globalEntry < SEEN_ARTICLE_TTL) return false;
    if (seen.has(hash)) return false;

    seen.add(hash);
    seenArticlesGlobal.set(hash, now);
    if (seenArticlesGlobal.size > MAX_CACHE_SIZE) trimSeenArticlesGlobalIfNeeded();
    return true;
  });
}

// ============================================
// CACHE MANAGEMENT
// ============================================
const NEWS_CACHE_MAX = Math.max(50, Math.floor(MAX_CACHE_SIZE / 20));
const NEWS_CACHE_TRIM = Math.max(25, Math.floor(NEWS_CACHE_MAX / 2));

function cleanOldCache() {
  const now = Date.now();

  for (const [hash, ts] of seenArticlesGlobal.entries()) {
    if (now - ts > SEEN_ARTICLE_TTL) seenArticlesGlobal.delete(hash);
  }

  trimSeenArticlesGlobalIfNeeded();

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
        defaultSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        connectSrc: ["'self'", 'https:'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
  })
);

// ============================================
// CORS
// ============================================
const NETLIFY_ORIGIN = process.env.NETLIFY_URL || 'https://trusted-news-updates.netlify.app';

const EXTRA_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map(o => o.trim())
  .filter(Boolean);

function isOriginAllowed(origin) {
  if (!origin) return !REQUIRE_BROWSER_ORIGIN;
  if (origin === NETLIFY_ORIGIN) return true;
  if (/^https:\/\/[a-zA-Z0-9_-]+\.netlify\.app$/.test(origin)) return true;
  if (/^https:\/\/[a-zA-Z0-9_-]+\.github\.io$/.test(origin)) return true;
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return true;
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
// NOTE: Express 5 (path-to-regexp v7+) removed support for the bare '*'
// wildcard used here in Express 4 — it now throws "Missing parameter name"
// at server startup, crashing the whole process before it can bind a port.
// Confirmed against Express's official v5 migration guide: wildcards must be
// named, e.g. '/*splat' or '/{*splat}' (the name is arbitrary). This CORS
// preflight handler needs to catch every path, including the root, so we use
// the brace form. If this app is running on Express 4, this syntax also works
// there since Express 4's router still accepts named-parameter-style paths.
app.options('/{*splat}', cors(corsOptions));

// ============================================
// RATE LIMITERS
// ============================================
// IPv6-safe key extraction, per express-rate-limit's own documented fix for
// ERR_ERL_KEY_GEN_IPV6. Bucketing IPv6 addresses by a /56 subnet (their
// default) rather than the full address prevents a single client from
// generating unlimited distinct rate-limit buckets by rotating through their
// ISP-assigned IPv6 range, while still separating genuinely different users.
const { ipKeyGenerator } = rateLimit;

const globalLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW || '', 10) || 15 * 60 * 1000,
  max: parseInt(process.env.RATE_LIMIT_MAX || '', 10) || 3000,
  message: { error: 'Too many requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
  // IMPORTANT: this reads req.ip, NOT the raw X-Forwarded-For header directly.
  // req.ip is populated by Express itself using the `trust proxy` setting
  // above, which validates the header against the known single-hop topology.
  // The previous version read req.headers['x-forwarded-for'] by hand, which
  // is fully client-controlled when trust proxy isn't configured — any
  // client could set an arbitrary value there and get an unlimited personal
  // rate-limit bucket, defeating the limiter entirely.
  keyGenerator: (req) => ipKeyGenerator(req.ip || req.socket.remoteAddress || '')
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
      } else if (val && typeof val === 'object') {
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
  res.json = body => {
    try {
      res.setHeader('X-Response-Time', `${Date.now() - (res.locals._startTime || Date.now())}ms`);
      const isSearchOrHealth = req.path === '/health' || req.path.startsWith('/api/search');
      res.setHeader('Cache-Control', isSearchOrHealth ? 'no-store' : 'public, max-age=300, stale-while-revalidate=600');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return orig(body);
    } catch (err) {
      console.error('[res.json error]', err.message);
      if (!res.headersSent) {
        res.statusCode = 500;
      }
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
// req.ip is now correctly populated by Express's own trust-proxy-validated
// logic (see app.set('trust proxy', ...) above) rather than manually
// re-parsing X-Forwarded-For here, which duplicated logic and could disagree
// with what the rate limiter actually used to key requests.
app.use((req, _res, next) => {
  const ipRaw = req.ip || req.socket.remoteAddress || '';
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
  newsapi: process.env.NEWSAPI_KEY || '',
  newsdata: process.env.NEWSDATA_KEY || '',
  gnews: process.env.GNEWS_KEY || '',
  currents: process.env.CURRENTS_KEY || '',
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
    'in', 'us', 'gb', 'ca', 'au', 'de', 'fr', 'es',
    'jp', 'cn', 'br', 'mx', 'it', 'ru', 'kr', 'sa', 'ae'
  ];
  const validLanguages = [
    'en', 'hi', 'es', 'fr', 'de', 'ja', 'zh', 'ar', 'pt', 'ru', 'it', 'ko'
  ];

  const c = String(country || 'in').toLowerCase().trim().slice(0, 2).replace(/[^a-z]/g, '');
  const l = String(language || 'en').toLowerCase().trim().slice(0, 2).replace(/[^a-z]/g, '');

  return {
    country: validCountries.includes(c) ? c : 'in',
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

function toTimestamp(dateValue) {
  if (!dateValue || typeof dateValue !== 'string') return 0;
  const ts = Date.parse(dateValue);
  return Number.isNaN(ts) ? 0 : ts;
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
        headers: { 'User-Agent': 'UpdatesNewsBackend/2.1', Accept: 'application/json' }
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

async function fetchJsonArray(url, mapper, sourceName) {
  const res = await fetchWithTimeout(url);
  if (!res.ok) throw new Error(`${sourceName}: HTTP ${res.status}`);
  const data = await res.json();
  return mapper(data);
}

// ============================================
// PARALLEL FETCH FROM ALL APIS
// ============================================
async function fetchAllAPIs(country, language) {
  const apis = [
    {
      name: 'newsapi',
      enabled: Boolean(API_KEYS.newsapi),
      url: `https://newsapi.org/v2/top-headlines?country=${country}&language=${language}&apiKey=${API_KEYS.newsapi}&pageSize=100`,
      transform: d => d.articles || []
    },
    {
      name: 'gnews',
      enabled: Boolean(API_KEYS.gnews),
      url: `https://gnews.io/api/v4/top-headlines?country=${country}&lang=${language}&apikey=${API_KEYS.gnews}&max=100`,
      transform: d => d.articles || []
    },
    {
      name: 'newsdata',
      enabled: Boolean(API_KEYS.newsdata),
      url: `https://newsdata.io/api/1/news?apikey=${API_KEYS.newsdata}&country=${country}&language=${language}`,
      transform: d => (d.results || []).map(r => ({
        title: r.title,
        description: r.description,
        url: r.link,
        urlToImage: r.image_url,
        source: { name: r.source_id || 'NewsData' },
        publishedAt: r.pubDate
      }))
    },
    {
      name: 'currents',
      enabled: Boolean(API_KEYS.currents),
      url: `https://api.currentsapi.services/v1/latest-news?apiKey=${API_KEYS.currents}&language=${language}&country=${country}`,
      transform: d => (d.news || []).map(n => ({
        title: n.title,
        description: n.description,
        url: n.url,
        urlToImage: n.image,
        source: { name: n.author || 'Currents' },
        publishedAt: n.published
      }))
    },
    {
      name: 'worldnews',
      enabled: Boolean(API_KEYS.worldnews),
      url: `https://api.worldnewsapi.com/search-news?language=${language}&source-country=${country}&number=100&api-key=${API_KEYS.worldnews}`,
      transform: d => (d.news || []).map(n => ({
        title: n.title,
        description: n.text || n.summary,
        url: n.url,
        urlToImage: n.image,
        source: { name: n.author || 'WorldNews' },
        publishedAt: n.publish_date
      }))
    }
  ].filter(api => api.enabled);

  const results = await Promise.allSettled(
    apis.map(async api => {
      try {
        const articles = await fetchJsonArray(api.url, api.transform, api.name);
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
    message: 'Updates News API - Backend v2.1',
    version: '2.1.0',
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
    articles.sort((a, b) => toTimestamp(b.publishedAt) - toTimestamp(a.publishedAt));

    console.log(`/api/all returning ${articles.length} articles`);

    const payload = {
      status: 'ok',
      totalResults: articles.length,
      home: articles.slice(0, HOME_LIMIT),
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

    const url = buildUrl(country, language);
    const articlesRaw = await fetchJsonArray(url, transformRaw, key);

    let articles = dedupLocal(articlesRaw);
    articles = sanitizeArticles(articles);
    articles.sort((a, b) => toTimestamp(b.publishedAt) - toTimestamp(a.publishedAt));

    const payload = {
      status: 'ok',
      totalResults: articles.length,
      home: articles.slice(0, HOME_LIMIT),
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
  handleSingleAPI(
    req,
    res,
    'newsapi',
    (c, l) => `https://newsapi.org/v2/top-headlines?country=${c}&language=${l}&apiKey=${API_KEYS.newsapi}&pageSize=100`,
    d => d.articles || []
  )
);

// GNews
app.get('/api/gnews', globalLimiter, apiLimiter, (req, res) => {
  const lang = req.query.lang || req.query.language;
  return handleSingleAPI(
    { query: { ...req.query, language: lang } },
    res,
    'gnews',
    (c, l) => `https://gnews.io/api/v4/top-headlines?country=${c}&lang=${l}&apikey=${API_KEYS.gnews}&max=100`,
    d => d.articles || []
  );
});

// NewsData
app.get('/api/newsdata', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(
    req,
    res,
    'newsdata',
    (c, l) => `https://newsdata.io/api/1/news?apikey=${API_KEYS.newsdata}&country=${c}&language=${l}`,
    d => (d.results || []).map(r => ({
      title: r.title,
      description: r.description,
      url: r.link,
      urlToImage: r.image_url,
      source: { name: r.source_id || 'NewsData' },
      publishedAt: r.pubDate
    }))
  )
);

// Currents
app.get('/api/currents', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(
    req,
    res,
    'currents',
    (c, l) => `https://api.currentsapi.services/v1/latest-news?apiKey=${API_KEYS.currents}&language=${l}&country=${c}`,
    d => (d.news || []).map(n => ({
      title: n.title,
      description: n.description,
      url: n.url,
      urlToImage: n.image,
      source: { name: n.author || 'Currents' },
      publishedAt: n.published
    }))
  )
);

// WorldNews
app.get('/api/worldnews', globalLimiter, apiLimiter, (req, res) =>
  handleSingleAPI(
    req,
    res,
    'worldnews',
    (c, l) => `https://api.worldnewsapi.com/search-news?language=${l}&source-country=${c}&number=100&api-key=${API_KEYS.worldnews}`,
    d => (d.news || []).map(n => ({
      title: n.title,
      description: n.text || n.summary,
      url: n.url,
      urlToImage: n.image,
      source: { name: n.author || 'WorldNews' },
      publishedAt: n.publish_date
    }))
  )
);

// ============================================
// SEARCH
// ============================================
app.get('/api/search', globalLimiter, searchLimiter, async (req, res) => {
  const query = validateSearchQuery(req.query.q);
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
      API_KEYS.newsapi
        ? fetchJsonArray(
            `https://newsapi.org/v2/everything?q=${encodeURIComponent(query)}&language=${language}&apiKey=${API_KEYS.newsapi}&pageSize=50&sortBy=relevancy`,
            d => d.articles || [],
            'newsapi'
          ).catch(() => [])
        : Promise.resolve([]),

      API_KEYS.gnews
        ? fetchJsonArray(
            `https://gnews.io/api/v4/search?q=${encodeURIComponent(query)}&lang=${language}&apikey=${API_KEYS.gnews}&max=50`,
            d => d.articles || [],
            'gnews'
          ).catch(() => [])
        : Promise.resolve([]),

      API_KEYS.newsdata
        ? fetchJsonArray(
            `https://newsdata.io/api/1/news?apikey=${API_KEYS.newsdata}&q=${encodeURIComponent(query)}&language=${language}`,
            d => (d.results || []).map(r => ({
              title: r.title,
              description: r.description,
              url: r.link,
              urlToImage: r.image_url,
              source: { name: r.source_id || 'NewsData' },
              publishedAt: r.pubDate
            })),
            'newsdata'
          ).catch(() => [])
        : Promise.resolve([])
    ];

    const results = await Promise.all(tasks);
    let all = results.flat();
    all = dedupLocal(all);
    all = sanitizeArticles(all);
    all.sort((a, b) => toTimestamp(b.publishedAt) - toTimestamp(a.publishedAt));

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
    path: req.path,
    method: req.method,
    stack: process.env.NODE_ENV === 'development' ? err.stack : undefined
  });

  res.status(err.status || 500).json({
    error: err.message || 'Internal server error',
    timestamp: new Date().toISOString(),
    requestId: crypto.randomBytes(8).toString('hex')
  });
});

// ============================================
// PROCESS-LEVEL SAFETY NETS
// ============================================
process.on('uncaughtException', err => {
  console.error('[FATAL] uncaughtException:', err.message, err.stack);
});

process.on('unhandledRejection', reason => {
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
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

// ============================================
// START
// ============================================
server = app.listen(PORT, () => {
  console.log(`Updates News API v2.1 listening on port ${PORT}`);
});

module.exports = app;
