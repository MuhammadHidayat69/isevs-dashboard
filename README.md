# ISEVS — Intelligent Security Event Visualization System

Turns raw network traffic, Wireshark packet captures, and connection logs into
plain-English security alerts and risk scores, for people without SOC/SIEM
experience. Built with React + Vite.

## Run it locally

```bash
npm install
npm run dev
```

Then open the local URL it prints (usually http://localhost:5173).

## Build for production

```bash
npm run build
```

This outputs a static, ready-to-host site to the `dist/` folder. Preview it with:

```bash
npm run preview
```

## Notes

- The IoC ("known indicator of compromise") list and the demo capture are
  small static samples bundled for demonstration — not a live threat feed.
- This is a heuristic prototype for learning and triage support, not a
  production detection system.
