import { assertSafeOutboundUrl } from "@/lib/security";

export type AiProviderKey =
  | "auto"
  | "gemini"
  | "openai"
  | "anthropic"
  | "openrouter"
  | "custom"
  | "none";

export interface AiProviderStatus {
  key: Exclude<AiProviderKey, "auto" | "none">;
  label: string;
  configured: boolean;
  model: string;
  envHint: string;
}

export function getAiProvidersStatus(): AiProviderStatus[] {
  return [
    {
      key: "gemini",
      label: "Google Gemini",
      configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      model: process.env.GEMINI_MODEL?.trim() || "gemini-2.5-flash",
      envHint: "GEMINI_API_KEY",
    },
    {
      key: "openai",
      label: "OpenAI",
      configured: Boolean(process.env.OPENAI_API_KEY?.trim()),
      model: process.env.OPENAI_MODEL?.trim() || "gpt-4o-mini",
      envHint: "OPENAI_API_KEY",
    },
    {
      key: "anthropic",
      label: "Anthropic Claude",
      configured: Boolean(process.env.ANTHROPIC_API_KEY?.trim()),
      model: process.env.ANTHROPIC_MODEL?.trim() || "claude-3-5-haiku-latest",
      envHint: "ANTHROPIC_API_KEY",
    },
    {
      key: "openrouter",
      label: "OpenRouter",
      configured: Boolean(process.env.OPENROUTER_API_KEY?.trim()),
      model: process.env.OPENROUTER_MODEL?.trim() || "google/gemini-2.5-flash",
      envHint: "OPENROUTER_API_KEY",
    },
    {
      key: "custom",
      label: "Custom / Local (Ollama, LM Studio, vLLM)",
      configured: Boolean(
        process.env.CUSTOM_AI_BASE_URL?.trim() &&
          process.env.CUSTOM_AI_MODEL?.trim()
      ),
      model: process.env.CUSTOM_AI_MODEL?.trim() || "custom",
      envHint: "CUSTOM_AI_BASE_URL + CUSTOM_AI_MODEL",
    },
  ];
}

export function resolveActiveProvider(
  preferred: string | undefined
): Exclude<AiProviderKey, "auto" | "none"> | null {
  if (preferred === "none") return null;
  const statuses = getAiProvidersStatus();
  if (preferred && preferred !== "auto") {
    const match = statuses.find((s) => s.key === preferred && s.configured);
    return match ? match.key : null;
  }
  const first = statuses.find((s) => s.configured);
  return first ? first.key : null;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

async function callOpenAiCompatible(params: {
  url: string;
  apiKey?: string;
  model: string;
  system: string;
  messages: ChatMessage[];
  allowLocalHttp?: boolean;
  extraHeaders?: Record<string, string>;
}): Promise<string> {
  const safe = await assertSafeOutboundUrl(params.url, {
    allowLocalHttp: params.allowLocalHttp,
  });
  if (!safe.ok) {
    throw new Error(`AI endpoint blocked: ${safe.reason}`);
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  try {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "User-Agent": "CVEPatchRadar",
      ...(params.extraHeaders ?? {}),
    };
    if (params.apiKey) {
      headers.Authorization = `Bearer ${params.apiKey}`;
    }
    const res = await fetch(safe.url, {
      method: "POST",
      headers,
      redirect: "error",
      signal: ctrl.signal,
      body: JSON.stringify({
        model: params.model,
        max_tokens: 650,
        temperature: 0.2,
        messages: [
          { role: "system", content: params.system },
          ...params.messages.map((m) => ({ role: m.role, content: m.content })),
        ],
      }),
    });
    if (!res.ok) {
      throw new Error(`AI provider returned HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = data.choices?.[0]?.message?.content?.trim();
    if (!text) throw new Error("Empty response from AI provider");
    return text.slice(0, 4000);
  } finally {
    clearTimeout(timer);
  }
}

export async function generateWithProvider(params: {
  provider: Exclude<AiProviderKey, "auto" | "none">;
  system: string;
  messages: ChatMessage[];
}): Promise<{ text: string; providerLabel: string }> {
  const { provider, system, messages } = params;

  if (provider === "gemini") {
    const key = process.env.GEMINI_API_KEY?.trim();
    const model = process.env.GEMINI_MODEL?.trim() || "gemini-2.5-flash";
    if (!key) throw new Error("GEMINI_API_KEY is not configured");
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 20000);
    try {
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          redirect: "error",
          signal: ctrl.signal,
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: system }] },
            contents: messages.map((m) => ({
              role: m.role === "assistant" ? "model" : "user",
              parts: [{ text: m.content }],
            })),
            generationConfig: { maxOutputTokens: 650, temperature: 0.2 },
          }),
        }
      );
      if (!res.ok) throw new Error(`Gemini returned HTTP ${res.status}`);
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const text = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
      if (!text) throw new Error("Empty Gemini response");
      return { text: text.slice(0, 4000), providerLabel: `Gemini (${model})` };
    } finally {
      clearTimeout(timer);
    }
  }

  if (provider === "anthropic") {
    const key = process.env.ANTHROPIC_API_KEY?.trim();
    const model = process.env.ANTHROPIC_MODEL?.trim() || "claude-3-5-haiku-latest";
    if (!key) throw new Error("ANTHROPIC_API_KEY is not configured");
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 20000);
    try {
      const res = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": key,
          "anthropic-version": "2023-06-01",
        },
        redirect: "error",
        signal: ctrl.signal,
        body: JSON.stringify({
          model,
          max_tokens: 650,
          system,
          messages: messages.map((m) => ({ role: m.role, content: m.content })),
        }),
      });
      if (!res.ok) throw new Error(`Anthropic returned HTTP ${res.status}`);
      const data = (await res.json()) as {
        content?: Array<{ type?: string; text?: string }>;
      };
      const text = data.content?.find((c) => c.type === "text")?.text?.trim();
      if (!text) throw new Error("Empty Anthropic response");
      return { text: text.slice(0, 4000), providerLabel: `Claude (${model})` };
    } finally {
      clearTimeout(timer);
    }
  }

  if (provider === "openai") {
    const key = process.env.OPENAI_API_KEY?.trim();
    const model = process.env.OPENAI_MODEL?.trim() || "gpt-4o-mini";
    if (!key) throw new Error("OPENAI_API_KEY is not configured");
    const text = await callOpenAiCompatible({
      url: "https://api.openai.com/v1/chat/completions",
      apiKey: key,
      model,
      system,
      messages,
    });
    return { text, providerLabel: `OpenAI (${model})` };
  }

  if (provider === "openrouter") {
    const key = process.env.OPENROUTER_API_KEY?.trim();
    const model = process.env.OPENROUTER_MODEL?.trim() || "google/gemini-2.5-flash";
    if (!key) throw new Error("OPENROUTER_API_KEY is not configured");
    const text = await callOpenAiCompatible({
      url: "https://openrouter.ai/api/v1/chat/completions",
      apiKey: key,
      model,
      system,
      messages,
      extraHeaders: { "X-Title": "CVEPatchRadar" },
    });
    return { text, providerLabel: `OpenRouter (${model})` };
  }

  // Custom / Local OpenAI-compatible (Ollama, LM Studio, vLLM, etc.)
  const baseUrl = process.env.CUSTOM_AI_BASE_URL?.trim()?.replace(/\/+$/, "");
  const model = process.env.CUSTOM_AI_MODEL?.trim();
  const apiKey = process.env.CUSTOM_AI_API_KEY?.trim() || undefined;
  const allowLocalHttp = process.env.ALLOW_LOCAL_AI_URL === "true";
  if (!baseUrl || !model) {
    throw new Error("CUSTOM_AI_BASE_URL and CUSTOM_AI_MODEL must be set");
  }
  const endpoint = baseUrl.endsWith("/chat/completions")
    ? baseUrl
    : `${baseUrl}/chat/completions`;
  const text = await callOpenAiCompatible({
    url: endpoint,
    apiKey,
    model,
    system,
    messages,
    allowLocalHttp,
  });
  return { text, providerLabel: `Custom (${model})` };
}
