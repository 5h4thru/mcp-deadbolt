import {
  createDeadboltApp,
  seedDemoServerIfEnabled,
} from "./server/app.js";
import { loadServerConfig } from "./server/config.js";
import { createLogger } from "./server/logger.js";
import { FirestoreDeadboltStore } from "./store/firestore.js";
import { InMemoryDeadboltStore } from "./store/memory.js";
import type { DeadboltStore } from "./store/types.js";

async function main(): Promise<void> {
  const logger = createLogger();
  const config = loadServerConfig();

  const store: DeadboltStore =
    config.storage.backend === "memory"
      ? new InMemoryDeadboltStore()
      : new FirestoreDeadboltStore({
          projectId: config.storage.gcpProjectId,
          databaseId: config.storage.firestoreDatabaseId,
        });

  await seedDemoServerIfEnabled(config, store);

  const { app } = createDeadboltApp({ config, store, logger });

  const host = process.env.K_SERVICE ? "0.0.0.0" : "127.0.0.1";
  const server = app.listen(config.port, host, () => {
    const displayUrl = process.env.K_SERVICE
      ? config.publicBaseUrl
      : `http://localhost:${config.port}`;
    logger.info({
      action: "deadbolt_started",
      url: displayUrl,
      storeBackend: config.storage.backend,
      demoEnabled: config.gateway.enableDemoUpstream,
    });
  });

  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.on(signal, () => {
      logger.info({ action: "deadbolt_shutdown", signal });
      server.close(() => process.exit(0));
    });
  }
}

void main();
