'use strict';
const { subscribeToTopic } = require('../config/kafka');
const { processLogEvent } = require('../agents/detectionAgent');
const { indexLog } = require('./elasticsearchService');
const { normalize } = require('./logNormalizer');
const logger = require('../utils/logger');

// Start consumer: soc.logs.raw → normalize → ES index + detection pipeline
const startKafkaConsumer = async (io) => {
  await subscribeToTopic(
    'soc.logs.raw',
    process.env.KAFKA_GROUP_ID || 'soc-platform',
    async (data) => {
      const { organizationId, timestamp: _ts, ...raw } = data;
      if (!organizationId) return;

      // If the payload looks like it hasn't been normalized yet (no source_ip but has raw/message),
      // run it through the normalizer so vendor-specific fields are extracted.
      let logEvent = raw;
      if (!raw.source_ip && (raw.raw || raw.message)) {
        const hint = raw.vendor || raw.format || null;
        logEvent = normalize(raw.raw || raw.message, {
          vendor: hint,
          organizationId,
          sourceIp: raw.sourceIp || null,
        });
      }

      // ES indexing is fire-and-forget — never block detection on it
      indexLog(logEvent, organizationId).catch(e => logger.debug('ES index:', e.message));

      // Detection pipeline
      await processLogEvent(logEvent, organizationId, io);
    }
  );

  logger.info('Kafka consumer active: soc.logs.raw → normalize → detection pipeline');
};

module.exports = { startKafkaConsumer };
