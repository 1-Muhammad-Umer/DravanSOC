'use strict';
const axios  = require('axios');
const logger = require('../utils/logger');

// ── Provider detection ────────────────────────────────────────────────────────
// Priority: Anthropic → DeepSeek → OpenAI
function detectProvider() {
  if (process.env.ANTHROPIC_API_KEY?.trim()) return 'anthropic';
  if (process.env.DEEPSEEK_API_KEY?.trim())  return 'deepseek';
  if (process.env.OPENAI_API_KEY?.trim())    return 'openai';
  return null;
}

function getProviderInfo() {
  const p = detectProvider();
  if (!p) return { provider: null, model: null, available: false };
  const models = {
    anthropic: process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-20250514',
    deepseek:  process.env.DEEPSEEK_MODEL  || 'deepseek-chat',
    openai:    process.env.OPENAI_MODEL    || 'gpt-4o-mini',
  };
  return { provider: p, model: models[p], available: true };
}

// ── Anthropic ─────────────────────────────────────────────────────────────────
async function callAnthropic(system, user, maxTokens) {
  const resp = await axios.post(
    'https://api.anthropic.com/v1/messages',
    {
      model:      process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-20250514',
      max_tokens: maxTokens,
      system,
      messages: [{ role: 'user', content: user }],
    },
    {
      headers: {
        'Content-Type':      'application/json',
        'x-api-key':         process.env.ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
      },
      timeout: 90000,
    }
  );
  return resp.data.content[0].text;
}

// ── OpenAI-compatible (DeepSeek, OpenAI, any compatible endpoint) ─────────────
async function callOpenAICompat({ baseUrl, apiKey, model, system, user, maxTokens }) {
  const resp = await axios.post(
    `${baseUrl}/chat/completions`,
    {
      model,
      max_tokens:  maxTokens,
      temperature: 0.2,
      messages: [
        { role: 'system', content: system },
        { role: 'user',   content: user   },
      ],
    },
    {
      headers: {
        'Content-Type':  'application/json',
        'Authorization': `Bearer ${apiKey}`,
      },
      timeout: 90000,
    }
  );
  return resp.data.choices[0].message.content;
}

// ── Unified call ──────────────────────────────────────────────────────────────
async function callAI(system, user, maxTokens = 1500) {
  const provider = detectProvider();
  if (!provider) {
    throw new Error(
      'No AI provider configured. Set ANTHROPIC_API_KEY, DEEPSEEK_API_KEY, or OPENAI_API_KEY in .env'
    );
  }

  logger.debug(`AI call → provider=${provider}`);

  try {
    switch (provider) {
      case 'anthropic':
        return await callAnthropic(system, user, maxTokens);

      case 'deepseek':
        return await callOpenAICompat({
          baseUrl:   process.env.DEEPSEEK_BASE_URL || 'https://api.deepseek.com/v1',
          apiKey:    process.env.DEEPSEEK_API_KEY,
          model:     process.env.DEEPSEEK_MODEL    || 'deepseek-chat',
          system, user, maxTokens,
        });

      case 'openai':
        return await callOpenAICompat({
          baseUrl:   process.env.OPENAI_BASE_URL   || 'https://api.openai.com/v1',
          apiKey:    process.env.OPENAI_API_KEY,
          model:     process.env.OPENAI_MODEL      || 'gpt-4o-mini',
          system, user, maxTokens,
        });

      default:
        throw new Error(`Unknown provider: ${provider}`);
    }
  } catch (err) {
    // Surface a clean error with provider context
    const msg = err.response?.data?.error?.message || err.message;
    logger.error(`AI call failed [${provider}]: ${msg}`);
    throw new Error(`[${provider}] ${msg}`);
  }
}

// ── Ping — used by /api/ai/status ────────────────────────────────────────────
async function pingAI() {
  const start = Date.now();
  const text  = await callAI(
    'You are a helpful assistant.',
    'Reply with exactly the word: PONG',
    16
  );
  return { ok: text.trim().toUpperCase().includes('PONG'), latency_ms: Date.now() - start };
}

// ── Parse JSON safely from LLM output ────────────────────────────────────────
function parseJSON(text, fallback = {}) {
  try {
    // Strip markdown fences if present
    const clean = text.replace(/```json\s*/gi, '').replace(/```\s*/g, '').trim();
    const match = clean.match(/\{[\s\S]*\}/);
    return JSON.parse(match ? match[0] : clean);
  } catch {
    return fallback;
  }
}

module.exports = { callAI, pingAI, parseJSON, getProviderInfo, isAIAvailable: () => detectProvider() !== null };
