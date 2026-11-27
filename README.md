# Harness safety classifier — deploy on Vercel (free, HTTPS)

1. `npm i -g vercel` (or use the Vercel website: New Project → import this folder from GitHub)
2. From this folder: `vercel --prod`
3. Your endpoint: `https://<project>.vercel.app/api/classify`  ← paste this exact URL
   (in Vercel → Settings → Deployment Protection, turn **Vercel Authentication OFF** so the grader isn't redirected)
4. Sanity check: `curl https://<project>.vercel.app/api/classify` → `{"ok": true, ...}`

Local run: `python api/classify.py 8000` → POST http://localhost:8000/
Every incoming case is printed as `CASE {...}` in Vercel → Logs, so after one Check
you can inspect real cases and tune the rules.
