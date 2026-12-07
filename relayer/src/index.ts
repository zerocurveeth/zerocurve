import { createViemChainClient } from './chain.js';
import { loadDotEnvFile, parseConfigFromEnv } from './config.js';
import { createPrivacyLogger } from './logger.js';
import { createRelayerServer } from './server.js';

async function main(): Promise<void> {
  loadDotEnvFile();
  const logger = createPrivacyLogger();
  const config = parseConfigFromEnv(process.env);
  const chain = createViemChainClient(config);

  await chain.init();

  const handle = createRelayerServer({ config, chain, logger });
  await handle.start();

  const shutdown = (signal: string) => {
    logger.info('relayer_stopping', { signal });
    void handle.close().finally(() => process.exit(0));
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : 'Fatal startup error';
  process.stderr.write(`${JSON.stringify({ ts: new Date().toISOString(), level: 'error', event: 'relayer_fatal', reason: msg })}\n`);
  process.exit(1);
});
