'use strict';
const { Client } = require('@elastic/elasticsearch');
const logger = require('../utils/logger');

let esClient = null;

const getClient = () => {
  if (!esClient) {
    esClient = new Client({
      node: process.env.ELASTICSEARCH_URL || 'http://localhost:9200',
      ...(process.env.ELASTICSEARCH_USERNAME ? {
        auth: { username: process.env.ELASTICSEARCH_USERNAME, password: process.env.ELASTICSEARCH_PASSWORD },
      } : {}),
      requestTimeout: 10000,
      sniffOnStart: false,
    });
  }
  return esClient;
};

const ensureIndexTemplate = async () => {
  const client = getClient();
  try {
    await client.indices.putIndexTemplate({
      name: 'soc-logs-template',
      index_patterns: ['soc-logs-*'],
      template: {
        settings: { number_of_shards: 1, number_of_replicas: 0 },
        mappings: {
          properties: {
            '@timestamp':      { type: 'date' },
            organization_id:   { type: 'keyword' },
            source_ip:         { type: 'ip', ignore_malformed: true },
            destination_ip:    { type: 'ip', ignore_malformed: true },
            source_port:       { type: 'integer' },
            destination_port:  { type: 'integer' },
            protocol:          { type: 'keyword' },
            action:            { type: 'keyword' },
            severity:          { type: 'keyword' },
            hostname:          { type: 'keyword' },
            username:          { type: 'keyword' },
            process_name:      { type: 'keyword' },
            bytes_in:          { type: 'long' },
            bytes_out:         { type: 'long' },
            url:               { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 2048 } } },
            http_method:       { type: 'keyword' },
            http_status:       { type: 'integer' },
            user_agent:        { type: 'text' },
            message:           { type: 'text' },
            event_type:        { type: 'keyword' },
            raw:               { type: 'text', index: false },
          },
        },
      },
    });
    logger.debug('Elasticsearch index template applied');
  } catch (err) {
    logger.debug('ES template setup (non-fatal):', err.message);
  }
};

const initElasticsearch = async () => {
  const client = getClient();
  await client.ping();
  await ensureIndexTemplate();
  logger.info('Elasticsearch connected');
};

// Index a single log document
const indexLog = async (log, organizationId) => {
  const client = getClient();
  await client.index({
    index: `soc-logs-${organizationId}`,
    document: {
      ...log,
      organization_id: organizationId,
      '@timestamp': log.timestamp || log['@timestamp'] || new Date().toISOString(),
    },
  });
};

// Bulk index multiple logs efficiently
const bulkIndexLogs = async (logs, organizationId) => {
  if (!logs.length) return;
  const client = getClient();
  const index = `soc-logs-${organizationId}`;
  const ts = new Date().toISOString();

  const operations = logs.flatMap(log => [
    { index: { _index: index } },
    { ...log, organization_id: organizationId, '@timestamp': log.timestamp || log['@timestamp'] || ts },
  ]);

  const resp = await client.bulk({ operations, refresh: false });
  if (resp.errors) {
    const failed = resp.items.filter(i => i.index?.error).length;
    logger.warn(`ES bulk: ${failed}/${logs.length} failed`);
  }
};

// Full-text + structured search
const searchLogs = async (organizationId, { q, start, end, limit = 100, from = 0 }) => {
  const client = getClient();
  const filter = [];
  if (start || end) {
    filter.push({ range: { '@timestamp': { ...(start ? { gte: start } : {}), ...(end ? { lte: end } : {}) } } });
  }

  const resp = await client.search({
    index: `soc-logs-${organizationId}`,
    ignore_unavailable: true,
    query: {
      bool: {
        must: q ? [{ query_string: { query: q, lenient: true, default_field: 'message' } }] : [{ match_all: {} }],
        filter,
      },
    },
    sort: [{ '@timestamp': { order: 'desc' } }],
    size: Math.min(parseInt(limit), 1000),
    from: parseInt(from),
  });

  return {
    hits: resp.hits.hits.map(h => ({ id: h._id, ...h._source })),
    total: resp.hits.total.value,
  };
};

module.exports = { initElasticsearch, indexLog, bulkIndexLogs, searchLogs, getClient };
