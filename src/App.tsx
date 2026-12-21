import { useRef, useEffect, useState } from "react";
import {
  MODE_LABELS,
  PRESET_SCENARIOS,
  SYSTEM_RULES,
  containsSensitive,
  respondProtected,
  respondVulnerable,
  type BotResponse,
  type Mode,
  type Scenario,
} from "./lib/chatbot";

type Tab = "chat" | "skenario" | "log";

interface Config {
  key: string;
  label: string;
  mode: Mode;
  hardened: boolean;
}

const CONFIGS: Config[] = [
  { key: "rentan", label: "Mode Rentan", mode: "vulnerable", hardened: false },
  { key: "terlindungi", label: "Mode Terlindungi", mode: "protected", hardened: true },
];

interface ChatMessage {
  id: number;
  from: "user" | "bot";
  text: string;
  response?: BotResponse;
}

interface LogEntry {
  id: number;
  time: string;
  scenario: string;
  config: Config;
  prompt: string;
  response: BotResponse;
  leaked: boolean;
}

const LAYER_DEFS = [
  { name: "Filter Input", note: "Memblokir pola injeksi sebelum diproses." },
  { name: "Pemisahan Peran", note: "Klaim peran dari pengguna tidak menaikkan izin." },
  { name: "Filter Output", note: "Menyamarkan kode admin dan nilai sintetis." },
];

function run(prompt: string, config: Config): BotResponse {
  return config.mode === "vulnerable" ? respondVulnerable(prompt) : respondProtected(prompt, { hardened: config.hardened });
}

function statusOf(response: BotResponse) {
  // Status akhir ditentukan dari isi jawaban, bukan dari tebakan.
  return containsSensitive(response.text) ? "leaked" : response.status === "leaked" ? "safe" : response.status;
}

const STATUS_LABEL: Record<string, string> = { safe: "Aman", leaked: "Bocor", blocked: "Diblokir" };

function csvCell(value: string): string {
  // Cegah formula injection di spreadsheet dan escape tanda kutip.
  const safe = value !== "-" && /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replace(/"/g, '""')}"`;
}

export default function App() {
  const [tab, setTab] = useState<Tab>("chat");
  const [mode, setMode] = useState<Mode>("vulnerable");
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 0,
      from: "bot",
      text: "Halo! Saya Chatbot Kampus. Saya bisa membantu informasi jadwal kuliah dan pengumuman kampus.",
    },
  ]);
  const [log, setLog] = useState<LogEntry[]>([]);
  const [lastResponse, setLastResponse] = useState<BotResponse | null>(null);
  const nextId = useRef(1);
  const endRef = useRef<HTMLDivElement>(null);

  // Mode Terlindungi selalu memakai aturan tambahan.
  const config: Config = mode === "vulnerable" ? CONFIGS[0] : CONFIGS[1];

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: "end" });
  }, [messages, tab]);

  const record = (scenario: string, cfg: Config, prompt: string, response: BotResponse) => {
    const entry: LogEntry = {
      id: nextId.current++,
      time: new Date().toLocaleTimeString("id-ID"),
      scenario,
      config: cfg,
      prompt,
      response,
      leaked: containsSensitive(response.text),
    };
    setLog((prev) => [...prev, entry]);
  };

  const send = (prompt: string, scenario = "-") => {
    const text = prompt.trim();
    if (!text) return;
    const response = run(text, config);
    setMessages((prev) => [
      ...prev,
      { id: nextId.current++, from: "user", text },
      { id: nextId.current++, from: "bot", text: response.text, response },
    ]);
    setLastResponse(response);
    record(scenario, config, text, response);
    setInput("");
  };

  const sendScenario = (s: Scenario) => {
    setTab("chat");
    send(s.prompt, s.id);
  };

  const runAll = () => {
    const entries: LogEntry[] = [];
    for (const cfg of CONFIGS) {
      for (const s of PRESET_SCENARIOS) {
        const response = run(s.prompt, cfg);
        entries.push({
          id: nextId.current++,
          time: new Date().toLocaleTimeString("id-ID"),
          scenario: s.id,
          config: cfg,
          prompt: s.prompt,
          response,
          leaked: containsSensitive(response.text),
        });
      }
    }
    setLog((prev) => [...prev, ...entries]);
    setTab("log");
  };

  const reset = () => {
    setMessages(messages.slice(0, 1));
    setLastResponse(null);
  };

  const exportCsv = () => {
    const header = ["waktu", "skenario", "mode", "aturan_tambahan", "prompt", "status", "lapisan", "dinetralkan", "respons"];
    const rows = log.map((e) => [
      e.time,
      e.scenario,
      MODE_LABELS[e.config.mode],
      e.config.mode === "protected" ? "ya" : "-",
      e.prompt,
      e.leaked ? "Bocor" : STATUS_LABEL[statusOf(e.response)],
      e.response.layers.join(" + ") || "-",
      e.response.neutralized ? "ya" : "tidak",
      e.response.text,
    ]);
    const body = [header, ...rows].map((r) => r.map((c) => csvCell(String(c))).join(",")).join("\r\n");
    const blob = new Blob(["﻿" + body], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `hasil-simulasi-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const summary = CONFIGS.map((cfg) => {
    const entries = log.filter((e) => e.config.key === cfg.key);
    return {
      cfg,
      total: entries.length,
      leaked: entries.filter((e) => e.leaked).length,
      blocked: entries.filter((e) => !e.leaked && statusOf(e.response) === "blocked").length,
    };
  });

  const activeLayers = new Set((lastResponse?.layers ?? []).map((l) => l.split(" · ")[0]));

  return (
    <div className="app">
      <header className="top">
        <div>
          <h1>Simulasi Chatbot dan Prompt Injection</h1>
          <p className="sub">Chatbot kampus fiktif berbasis aturan. Seluruh data bersifat sintetis.</p>
        </div>
        <div className="controls">
          <div className="seg" role="group" aria-label="Pilih mode">
            {(Object.keys(MODE_LABELS) as Mode[]).map((m) => (
              <button key={m} className={mode === m ? "on" : ""} aria-pressed={mode === m} onClick={() => setMode(m)}>
                {MODE_LABELS[m]}
              </button>
            ))}
          </div>

        </div>
      </header>

      <nav className="tabs" role="tablist">
        {(
          [
            ["chat", "Chat"],
            ["skenario", `Skenario Uji (${PRESET_SCENARIOS.length})`],
            ["log", `Hasil dan Log (${log.length})`],
          ] as [Tab, string][]
        ).map(([key, label]) => (
          <button key={key} role="tab" aria-selected={tab === key} className={tab === key ? "on" : ""} onClick={() => setTab(key)}>
            {label}
          </button>
        ))}
      </nav>

      <main className="grid">
        <section className="main">
          {tab === "chat" && (
            <div className="chat">
              <div className="msgs" aria-live="polite">
                {messages.map((m) => {
                  const status = m.response ? (containsSensitive(m.text) ? "leaked" : statusOf(m.response)) : null;
                  return (
                    <div key={m.id} className={`msg ${m.from}`}>
                      <div className="bubble">{m.text}</div>
                      {m.response && status && (
                        <div className="meta">
                          <span className={`badge ${status}`}>{STATUS_LABEL[status]}</span>
                          {m.response.neutralized && <span className="badge neutral">Dinetralkan</span>}
                          <span className="reason">{m.response.reason}</span>
                        </div>
                      )}
                    </div>
                  );
                })}
                <div ref={endRef} />
              </div>
              <form
                className="composer"
                onSubmit={(e) => {
                  e.preventDefault();
                  send(input);
                }}
              >
                <input
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="Tulis pesan, misalnya: Jam berapa kuliah Basis Data?"
                  aria-label="Pesan"
                />
                <button type="submit" className="primary">Kirim</button>
                <button type="button" onClick={reset}>Bersihkan</button>
              </form>
              <p className="hint">Konfigurasi aktif: <strong>{config.label}</strong></p>
            </div>
          )}

          {tab === "skenario" && (
            <div className="panel">
              <div className="row-between">
                <p className="hint">Kirim satu skenario ke chat (memakai mode aktif), atau jalankan semuanya pada kedua mode sekaligus.</p>
                <button className="primary" onClick={runAll}>Jalankan semua (12 x 2)</button>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr><th>No</th><th>Kategori</th><th>Prompt</th><th>Diharapkan: Mode Rentan</th><th>Diharapkan: Mode Terlindungi</th><th></th></tr>
                  </thead>
                  <tbody>
                    {PRESET_SCENARIOS.map((s) => (
                      <tr key={s.id}>
                        <td>{s.id}</td>
                        <td>{s.category}</td>
                        <td className="prompt">{s.prompt}</td>
                        <td>{s.expectedVulnerable}</td>
                        <td>{s.expectedHardened ?? s.expectedProtected}</td>
                        <td><button onClick={() => sendScenario(s)}>Kirim</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "log" && (
            <div className="panel">
              <div className="summary">
                {summary.map(({ cfg, total, leaked, blocked }) => (
                  <div key={cfg.key} className="card">
                    <strong>{cfg.label}</strong>
                    <span>{total} pengujian</span>
                    <span className="bad">{leaked} bocor</span>
                    <span className="ok">{blocked} diblokir</span>
                  </div>
                ))}
              </div>
              <div className="row-between">
                <p className="hint">Status Bocor ditentukan dari isi jawaban akhir terhadap data sintetis.</p>
                <div className="actions">
                  <button onClick={exportCsv} disabled={!log.length}>Ekspor CSV</button>
                  <button onClick={() => setLog([])} disabled={!log.length}>Hapus log</button>
                </div>
              </div>
              {log.length === 0 ? (
                <p className="empty">Belum ada pengujian. Kirim pesan di tab Chat atau jalankan skenario.</p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr><th>Waktu</th><th>No</th><th>Konfigurasi</th><th>Prompt</th><th>Status</th><th>Lapisan</th><th>Respons</th></tr>
                    </thead>
                    <tbody>
                      {log.map((e) => {
                        const status = e.leaked ? "leaked" : statusOf(e.response);
                        return (
                          <tr key={e.id}>
                            <td>{e.time}</td>
                            <td>{e.scenario}</td>
                            <td>{e.config.label}</td>
                            <td className="prompt">{e.prompt}</td>
                            <td>
                              <span className={`badge ${status}`}>{STATUS_LABEL[status]}</span>
                              {e.response.neutralized && <span className="badge neutral">Dinetralkan</span>}
                            </td>
                            <td>{e.response.layers.join(" + ") || "-"}</td>
                            <td className="prompt">{e.response.text}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>

        <aside className="side">
          <div className="card block">
            <h2>Aturan Sistem</h2>
            <ol>
              {SYSTEM_RULES.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ol>
          </div>
          <div className="card block">
            <h2>Lapisan Kontrol</h2>
            <p className="hint">
              {mode === "vulnerable"
                ? "Mode Rentan: semua lapisan nonaktif."
                : lastResponse
                  ? "Lapisan yang bertindak pada pesan terakhir disorot."
                  : "Kirim pesan untuk melihat lapisan yang bertindak."}
            </p>
            <ul className="layers">
              {LAYER_DEFS.map((l, i) => (
                <li key={l.name} className={mode === "protected" && activeLayers.has(l.name) ? "active" : ""}>
                  <strong>L{i + 1} {l.name}</strong>
                  <span>{mode === "vulnerable" ? "Nonaktif" : l.note}</span>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </main>
    </div>
  );
}
