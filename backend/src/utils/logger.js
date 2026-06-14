'use strict';
const { createLogger, format, transports } = require('winston');
const path = require('path');

const { combine, timestamp, printf, colorize, errors } = format;

const logFormat = printf(({ level, message, timestamp, stack, ...meta }) => {
  const metaStr = Object.keys(meta).length ? ' ' + JSON.stringify(meta) : '';
  return `${timestamp} [${level}]: ${stack || message}${metaStr}`;
});

const logger = createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: combine(
    timestamp({ format: 'YYYY-MM-DD HH:mm:ss' }),
    errors({ stack: true }),
    logFormat
  ),
  transports: [
    new transports.Console({
      format: combine(colorize(), timestamp({ format: 'HH:mm:ss' }), errors({ stack: true }), logFormat),
      silent: process.env.NODE_ENV === 'test',
    }),
  ],
});

// File transport in production
if (process.env.NODE_ENV === 'production' && process.env.LOG_FILE) {
  logger.add(new transports.File({
    filename: process.env.LOG_FILE,
    maxsize: 100 * 1024 * 1024,
    maxFiles: 30,
    tailable: true,
  }));
  logger.add(new transports.File({
    filename: path.join(path.dirname(process.env.LOG_FILE), 'error.log'),
    level: 'error',
  }));
}

module.exports = logger;
