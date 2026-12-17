const mongoose = require('mongoose');

const READY_STATE_LABELS = {
  0: 'disconnected',
  1: 'connected',
  2: 'connecting',
  3: 'disconnecting',
};

let listenersAttached = false;

function attachConnectionListeners() {
  if (listenersAttached) return;
  listenersAttached = true;

  mongoose.connection.on('connected', () => console.log('MongoDB connected'));
  mongoose.connection.on('reconnected', () => console.log('MongoDB reconnected'));
  mongoose.connection.on('disconnected', () => console.warn('MongoDB disconnected'));
  mongoose.connection.on('error', (err) => console.error('MongoDB runtime error:', err.message));
}

async function connectDB() {
  const uri = process.env.MONGO_URI?.trim();
  if (!uri) {
    throw new Error('MONGO_URI is not configured in environment variables.');
  }

  attachConnectionListeners();
  await mongoose.connect(uri);
}

async function disconnectDB() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.connection.close(false);
  }
}

function getDBStatus() {
  const stateCode = mongoose.connection.readyState;
  const state = READY_STATE_LABELS[stateCode] || 'unknown';
  return { state, healthy: stateCode === 1 };
}

module.exports = { connectDB, disconnectDB, getDBStatus };
