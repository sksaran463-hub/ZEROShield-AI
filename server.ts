import 'dotenv/config';
import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { loadServerEnv } from './src/server/config/env.ts';
import { createApiApp } from './src/server/app.ts';
import { createAppContainer } from './src/server/container.ts';

async function startServer(): Promise<void> {
  const env = loadServerEnv();
  const isProduction = env.NODE_ENV === 'production';

  const container = createAppContainer({
    firebaseProjectId: env.FIREBASE_PROJECT_ID,
    isProduction,
  });

  const app = createApiApp(container);

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(env.PORT, '0.0.0.0', () => {
    console.log(`ZEROShield AI server listening on http://0.0.0.0:${env.PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err instanceof Error ? err.message : 'Unknown error');
  process.exit(1);
});
