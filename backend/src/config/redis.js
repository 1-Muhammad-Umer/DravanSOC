'use strict';
const Redis = require('ioredis');
const logger = require('../utils/logger');

let redis;

const connectRedis = async () => {
  redis = new Redis({
    host: process.env.REDIS_HOST || 'localhost',
    port: parseInt(process.env.REDIS_PORT || '6379'),
    password: process.env.REDIS_PASSWORD || undefined,
    tls: process.env.REDIS_TLS === 'true' ? {} : undefined,
    retryStrategy: (times) => Math.min(times * 100, 3000),
    maxRetriesPerRequest: 3,
  });

  redis.on('error', (err) => logger.error('Redis error:', err.message));
  redis.on('connect', () => logger.info('Redis connected'));

  await redis.ping();
  return redis;
};

const getRedis = () => {
  if (!redis) throw new Error('Redis not initialized');
  return redis;
};

module.exports = { connectRedis, getRedis };
