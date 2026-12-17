require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { version } = require('./package.json');
const { connectDB, disconnectDB, getDBStatus } = require('./config/db');
const { initClamAV, getClamAVHealth } = require('./config/clamav');
const scanRoutes = require('./routes/scanRoutes');
const errorHandler = require('./middleware/errorHandler');


const app = express();
app.use(cors());
app.use(express.json());

function parsePort(raw) {
  const value = raw === undefined || raw === '' ? '5000' : String(raw).trim();
  if (!/^\d+$/.test(value)) {
    throw new Error(`Invalid PORT "${raw}": must be an integer between 1 and 65535.`);
  }
  const port = Number(value);
  if (port < 1 || port > 65535) {
    throw new Error(`Invalid PORT "${raw}": must be between 1 and 65535.`);
  }
  return port;
}

// Liveness: confirms the Node.js event loop is responsive
app.get('/api/live', (req, res) => {
  res.status(200).json({
    status: 'alive',
    timestamp: new Date().toISOString(),
    uptimeSeconds: Math.floor(process.uptime()),
  });
});

// Readiness / dependency health: 200 only when MongoDB and ClamAV are healthy
app.get('/api/health', async (req, res) => {
  const mongodb = getDBStatus();
  const clamav = await getClamAVHealth();

  let status = 'ok';
  let httpStatus = 200;
  let mode = 'full';

  if (!mongodb.healthy) {
    status = 'unhealthy';
    httpStatus = 503;
    mode = clamav.healthy ? 'clamav-only' : 'unavailable';
  } else if (!clamav.healthy) {
    status = 'degraded';
    httpStatus = 503;
    mode = 'heuristics-only';
  }

  res.status(httpStatus).json({
    status,
    version,
    mode,
    timestamp: new Date().toISOString(),
    uptimeSeconds: Math.floor(process.uptime()),
    dependencies: {
      mongodb: { state: mongodb.state },
      clamav: {
        state: clamav.state,
        clientInitialized: clamav.clientInitialized,
        lastCheckedAt: clamav.lastCheckedAt,
        lastSuccessfulScanAt: clamav.lastSuccessfulScanAt,
        ...(clamav.reason ? { reason: clamav.reason } : {}),
      },
    },
  });
});
app.use('/api', scanRoutes);

// 404 handler for unknown routes
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found.' });
});

// Centralized error handler (must be registered last)
app.use(errorHandler);

let httpServer = null;
let isShuttingDown = false;

async function shutdown(signal, exitCode = 0) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  console.log(`\nReceived ${signal}. Closing server gracefully...`);

  const forceExitTimer = setTimeout(() => {
    console.error('Graceful shutdown timed out; forcing exit.');
    process.exit(exitCode || 1);
  }, 10000);
  forceExitTimer.unref();

  try {
    if (httpServer) {
      await new Promise((resolve, reject) => {
        httpServer.close((err) => (err ? reject(err) : resolve()));
      });
    }
    await disconnectDB();
    clearTimeout(forceExitTimer);
    console.log('Shutdown complete.');
    process.exit(exitCode);
  } catch (err) {
    console.error('Error during shutdown:', err.message);
    process.exit(1);
  }
}

async function startServer() {
  const port = parsePort(process.env.PORT);

  await connectDB();
  const clamStatus = await initClamAV();

  await new Promise((resolve, reject) => {
    const server = app.listen(port);
    httpServer = server;

    server.once('listening', () => {
      console.log(`Server running on http://localhost:${port} (mode: ${clamStatus.state === 'connected' ? 'full' : 'heuristics-only'})`);
      resolve();
    });

    server.once('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        reject(new Error(`Port ${port} is already in use.`));
      } else {
        reject(err);
      }
    });
  });

  // Handle runtime server errors after startup
  httpServer.on('error', (err) => {
    console.error('HTTP server error:', err.message);
    shutdown('SERVER_ERROR', 1);
  });

  return httpServer;
}

if (require.main === module) {
  process.on('SIGTERM', () => shutdown('SIGTERM', 0));
  process.on('SIGINT', () => shutdown('SIGINT', 0));
  process.on('unhandledRejection', (reason) => {
    console.error('Unhandled Promise Rejection:', reason);
    shutdown('unhandledRejection', 1);
  });
  process.on('uncaughtException', (err) => {
    console.error('Uncaught Exception:', err.message);
    shutdown('uncaughtException', 1);
  });

  startServer().catch(async (err) => {
    console.error('Startup failed:', err.message);
    await disconnectDB().catch(() => {});
    process.exit(1);
  });
}

module.exports = { app, startServer, shutdown };
