# CyberGuard Frontend – Vercel Deployment & Integration Guide

**Frontend URL:** https://cyberguardd-iota.vercel.app/  
**Vercel Project:** `cyberguardd`  
**GitHub Repository:** `https://github.com/lucashuismans008-rgb/test.git`  

---

## 1. Architecture Overview

The CyberGuard user interface is a high-performance React 18 + TypeScript application powered by Vite, Tailwind CSS, and Lucide Icons. It is deployed to the **Vercel Global Edge Network**.

The frontend is completely decoupled from the persistent Python backend, connecting strictly via authenticated HTTPS REST endpoints and secure WebSockets.

---

## 2. Vercel Configuration Settings

In your Vercel project settings (`Settings` -> `Environment Variables`):

| Variable Name | Value | Purpose |
|---|---|---|
| `VITE_API_BASE_URL` | `https://your-backend.onrender.com` | Base URL for all API requests and agent downloads |

### Build Settings:
- **Framework Preset:** Vite
- **Root Directory:** `frontend`
- **Build Command:** `npm run build`
- **Output Directory:** `dist`
- **Install Command:** `npm install`

---

## 3. Single Page Application (SPA) Routing

CyberGuard utilizes client-side routing. The repository includes `vercel.json` configured with URL rewrites to prevent 404 errors on deep dashboard routes:

```json
{
  "rewrites": [
    { "source": "/(.*)", "destination": "/" }
  ]
}
```

---

## 4. Redeployment Procedure

When pushing changes to GitHub:
1. Vercel will automatically trigger a build webhook on commits to the `main` branch.
2. Vite compiles all TypeScript assets and CSS into the `dist/` directory.
3. Edge caches are invalidated, making the update live globally in under 45 seconds.

To test the production build locally:
```bash
cd frontend
npm run build
npm run preview
```
Navigate to `http://localhost:4173/` to preview the optimized bundle.
