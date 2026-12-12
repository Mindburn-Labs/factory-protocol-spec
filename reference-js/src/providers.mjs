import { defaultMockModelProvider } from './engine.mjs';

/**
 * Zero-dependency LLM provider adapters (Node 22 built-in fetch).
 * Supports: mock (default, $0), anthropic, openai, gemini.
 */
function buildPrompt({ factoryName, stepId, stepPrompt, inputs, stepInputs, feedback }) {
  const parts = [
    `Factory: ${factoryName} · Step: ${stepId}`,
    stepPrompt ? `Instructions:\n${stepPrompt}` : '',
    `Scoped step inputs (JSON):\n${JSON.stringify(stepInputs ?? inputs ?? {}, null, 2)}`,
    feedback ? `Reviewer/validator feedback to address:\n${feedback}` : '',
    `Respond ONLY with a valid JSON object matching the step's expected output.`
  ].filter(Boolean);
  return parts.join('\n\n');
}

function parseJsonResponse(text) {
  const trimmed = String(text || '').trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  try {
    return JSON.parse(candidate);
  } catch {
    return { text: trimmed };
  }
}

export function createModelProvider({ provider = 'mock', model = null } = {}) {
  if (provider === 'mock') return defaultMockModelProvider;

  if (provider === 'anthropic') {
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) throw new Error('ANTHROPIC_API_KEY is required for --provider anthropic.');
    const modelId = model || 'claude-sonnet-4-5';
    return async (ctx) => {
      const prompt = buildPrompt(ctx);
      const res = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': apiKey,
          'anthropic-version': '2023-06-01'
        },
        body: JSON.stringify({
          model: modelId,
          max_tokens: 2048,
          messages: [{ role: 'user', content: prompt }]
        })
      });
      if (!res.ok) throw Object.assign(new Error(`Anthropic API HTTP ${res.status}: ${await res.text()}`), { failureLayer: 'model' });
      const data = await res.json();
      const text = (data.content || []).map((c) => c.text || '').join('\n');
      const inTok = data.usage?.input_tokens || 0;
      const outTok = data.usage?.output_tokens || 0;
      return {
        output: parseJsonResponse(text),
        tokens: { input: inTok, output: outTok, cost_usd: (inTok * 3 + outTok * 15) / 1_000_000 }
      };
    };
  }

  if (provider === 'openai') {
    const apiKey = process.env.OPENAI_API_KEY;
    if (!apiKey) throw new Error('OPENAI_API_KEY is required for --provider openai.');
    const modelId = model || 'gpt-4.1-mini';
    return async (ctx) => {
      const prompt = buildPrompt(ctx);
      const res = await fetch('https://api.openai.com/v1/responses', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`
        },
        body: JSON.stringify({ model: modelId, input: prompt })
      });
      if (!res.ok) throw Object.assign(new Error(`OpenAI API HTTP ${res.status}: ${await res.text()}`), { failureLayer: 'model' });
      const data = await res.json();
      const text = data.output_text || '';
      const inTok = data.usage?.input_tokens || 0;
      const outTok = data.usage?.output_tokens || 0;
      return {
        output: parseJsonResponse(text),
        tokens: { input: inTok, output: outTok, cost_usd: (inTok * 0.4 + outTok * 1.6) / 1_000_000 }
      };
    };
  }

  if (provider === 'gemini') {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error('GEMINI_API_KEY is required for --provider gemini.');
    const modelId = model || 'gemini-2.5-flash';
    return async (ctx) => {
      const prompt = buildPrompt(ctx);
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelId)}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] })
      });
      if (!res.ok) throw Object.assign(new Error(`Gemini API HTTP ${res.status}: ${await res.text()}`), { failureLayer: 'model' });
      const data = await res.json();
      const text = data.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('\n') || '';
      const inTok = data.usageMetadata?.promptTokenCount || 0;
      const outTok = data.usageMetadata?.candidatesTokenCount || 0;
      return {
        output: parseJsonResponse(text),
        tokens: { input: inTok, output: outTok, cost_usd: (inTok * 0.3 + outTok * 2.5) / 1_000_000 }
      };
    };
  }

  throw new Error(`Unsupported provider "${provider}". Use mock | anthropic | openai | gemini.`);
}
