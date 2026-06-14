'use strict';
const { Kafka, logLevel } = require('kafkajs');
const logger = require('../utils/logger');

let producer, consumer, kafka;
let connected = false;

const initKafka = async () => {
  kafka = new Kafka({
    clientId: 'soc-platform',
    brokers: (process.env.KAFKA_BROKERS || 'localhost:9092').split(','),
    logLevel: logLevel.WARN,
    retry: { initialRetryTime: 300, retries: 5 },
  });

  producer = kafka.producer({ allowAutoTopicCreation: true });
  await producer.connect();
  connected = true;

  // Create standard topics
  const admin = kafka.admin();
  await admin.connect();
  await admin.createTopics({
    waitForLeaders: true,
    topics: [
      { topic: 'soc.logs.raw',        numPartitions: 3, replicationFactor: 1 },
      { topic: 'soc.alerts',          numPartitions: 3, replicationFactor: 1 },
      { topic: 'soc.incidents',       numPartitions: 1, replicationFactor: 1 },
      { topic: 'soc.agent.tasks',     numPartitions: 3, replicationFactor: 1 },
      { topic: 'soc.threat.intel',    numPartitions: 1, replicationFactor: 1 },
    ],
  }).catch(() => {}); // Topics may already exist
  await admin.disconnect();

  producer.on(producer.events.DISCONNECT, () => {
    connected = false;
    logger.warn('Kafka producer disconnected — direct processing fallback active');
  });

  logger.info('Kafka producer connected');
  return { producer, kafka };
};

// IMPORTANT: this throws when Kafka is unavailable so callers (ingest routes,
// syslog listener, GELF/HEC, etc.) can detect the failure and fall back to
// direct in-process detection. Do NOT swallow errors here — a silently-eaten
// exception means log events get dropped on the floor with no detection
// pipeline running at all.
const publishEvent = async (topic, message) => {
  if (!connected || !producer) {
    throw new Error('Kafka not connected');
  }
  await producer.send({
    topic,
    messages: [{ value: JSON.stringify({ ...message, timestamp: Date.now() }) }],
  });
};

const subscribeToTopic = async (topic, groupId, handler) => {
  const cons = kafka.consumer({ groupId });
  await cons.connect();
  await cons.subscribe({ topic, fromBeginning: false });
  await cons.run({
    eachMessage: async ({ message }) => {
      try {
        const data = JSON.parse(message.value.toString());
        await handler(data);
      } catch (err) {
        logger.error(`Kafka message handler error [${topic}]:`, err.message);
      }
    },
  });
  return cons;
};

const isKafkaConnected = () => connected;

module.exports = { initKafka, publishEvent, subscribeToTopic, isKafkaConnected };
