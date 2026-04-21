<div align="center">

# 📰 Updates News API
### Backend Service — v2.0.0

![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.0.0-brightgreen?style=flat-square&logo=node.js)
![Express](https://img.shields.io/badge/Express-4.x-lightgrey?style=flat-square&logo=express)
![License](https://img.shields.io/badge/License-Personal%20Use%20Only-red?style=flat-square)
![Status](https://img.shields.io/badge/Status-Production%20Ready-success?style=flat-square)

> ⚠️ **This project is strictly for personal use by the owner. It is not open-source, not available for public use, redistribution, or contribution of any kind.**

</div>

---

## 📌 Overview

Updates News API is a production-grade Node.js/Express backend that aggregates news in real-time from **5 independent news sources** simultaneously. It handles deduplication, caching, rate limiting, input sanitization, and graceful error fallback — all in a single, clean server.

Built for the **Updates** news app as a personal project.

---

## 🧱 Tech Stack

| Layer | Technology |
|---|---|
| Runtime | Node.js ≥ 18.0.0 |
| Framework | Express 4.x |
| Security | Helmet.js, CORS, express-rate-limit |
| Performance | Compression, In-memory caching |
| Config | dotenv |
| Dev Tools | Nodemon, ESLint |

---

## 🔑 News Sources

| # | Provider | Website |
|---|---|---|
| 1 | NewsAPI | [newsapi.org](https://newsapi.org) |
| 2 | GNews | [gnews.io](https://gnews.io) |
| 3 | NewsData | [newsdata.io](https://newsdata.io) |
| 4 | Currents API | [currentsapi.services](https://currentsapi.services) |
| 5 | WorldNews API | [worldnewsapi.com](https://worldnewsapi.com) |

---

## 🚀 Local Setup

### Prerequisites
- Node.js `v18.0.0` or higher
- API keys for all 5 providers above

### Steps

**1. Clone**
```bash
git clone https://github.com/vivivictor11111-pixel/Updates-.git
cd Updates-
```

**2. Install dependencies**
```bash
npm install
```

**3. Configure environment**
```bash
cp .env.example .env
# Open .env and fill in your API keys
```

**4. Run locally**
```bash
# Development (auto-restarts on file change)
npm run dev

# Production
npm start
```

---

## 📁 Project Structure

```
Updates-/
├── index.js          # Main server entry point
├── index.html        # Frontend
├── .env.example      # Environment variable template
├── .gitignore        # Git ignore rules
├── package.json      # Dependencies & scripts
└── _redirects        # Netlify routing rules
```

---

## ⚙️ Environment Variables

See `.env.example` for the full list. Key variables:

| Variable | Description |
|---|---|
| `PORT` | Server port (default: 3000) |
| `NODE_ENV` | `development` or `production` |
| `NEWSAPI_KEY` | NewsAPI key |
| `NEWSDATA_KEY` | NewsData.io key |
| `GNEWS_KEY` | GNews key |
| `CURRENTS_KEY` | Currents API key |
| `WORLDNEWS_KEY` | WorldNews API key |
| `CACHE_DURATION` | Cache TTL in ms (default: 1800000) |
| `RATE_LIMIT_WINDOW` | Rate limit window in ms (default: 900000) |
| `RATE_LIMIT_MAX` | Max requests per window per IP (default: 3000) |
| `ALLOWED_ORIGINS` | Comma-separated list of allowed CORS origins |

---

## 🔒 Security

- **Helmet.js** — sets secure HTTP headers
- **CORS** — restricted to allowed origins via `ALLOWED_ORIGINS`
- **express-rate-limit** — prevents abuse per IP
- **Input sanitization** — all query parameters validated before use
- **`.env` never committed** — secrets stay local via `.gitignore`

---

## 📜 License

This project is for **personal use only** by the owner. It is not open-source and is not available for public use, redistribution, or contribution of any kind.
