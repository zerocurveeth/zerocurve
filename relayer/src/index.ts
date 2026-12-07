import { createViemChainClient } from './chain.js';
import { loadDotEnvFile, parseConfigFromEnv } from './config.js';
import { createPrivacyLogger, redactSensitiveMessage } from './logger.js';
import { createRelayerServer } from './server.js';

async function main(): Promise<void> {
  loadDotEnvFile();
  const logger = createPrivacyLogger();
  const config = parseConfigFromEnv(process.env);
  const chain = createViemChainClient(config);

  // B-01: Defense-in-depth process guards so unexpected rejections never leak raw URLs/secrets
  process.on('unhandledRejection', () => {
    logger.error('process_unhandled_rejection', { reason: 'unhandled_promise_rejection' });
  });

  await chain.init();

  const handle = createRelayerServer({ config, chain, logger });
  await handle.start();

  let shuttingDown = false;
  const shutdown = (signal: string, exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info('relayer_stopping', { signal });
    void handle
      .close()
      .then(() => process.exit(exitCode))
      .catch(() => process.exit(1));
  };

  process.on('uncaughtException', () => {
    logger.error('process_uncaught_exception', { reason: 'uncaught_exception' });
    shutdown('uncaughtException', 1);
  });

  process.once('SIGINT', () => shutdown('SIGINT', 0));
  process.once('SIGTERM', () => shutdown('SIGTERM', 0));
}

main().catch((err) => {
  const rawMsg = err instanceof Error ? err.message : 'Fatal startup error';
  const safeReason = redactSensitiveMessage(rawMsg);
  process.stderr.write(
    `${JSON.stringify({
      ts: new Date().toISOString(),
      level: 'error',
      event: 'relayer_fatal',
      reason: safeReason,
    })}\n`,
  );
  process.exit(1);
});
