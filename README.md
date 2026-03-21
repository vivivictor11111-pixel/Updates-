<div align="center">

# 📰 Updates News API
### Backend Service — v11.2.0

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
| Dev Tools | Nodemon, ESLint, Jest |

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
