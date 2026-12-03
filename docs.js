// Keep the API key strictly in page memory; never persist to storage.
let explorerToken = "";
const snippetRefreshers = [];

function notifyTokenChanged() {
  for (const fn of snippetRefreshers) {
    fn();
  }
}

function getActiveToken() {
  const inputVal = (document.getElementById("apiKeyInput")?.value || "").trim();
  return inputVal || explorerToken;
}

function setExplorerToken(val) {
  explorerToken = (val || "").trim();
  const statusEl = document.getElementById("auth-status");
  if (statusEl) {
    if (explorerToken) {
      const prefix = explorerToken.length > 10 ? explorerToken.slice(0, 8) + "..." : "configured";
      statusEl.textContent = "Key active in memory (" + prefix + ")";
      statusEl.className = "auth-status active";
    } else {
      statusEl.textContent = "No key set (memory-only)";
      statusEl.className = "auth-status";
    }
  }
  notifyTokenChanged();
}

window.addEventListener("pagehide", () => {
  explorerToken = "";
  const input = document.getElementById("apiKeyInput");
  if (input) input.value = "";
});

function resolveRef(spec, obj) {
  if (!obj || typeof obj !== "object") return obj;
  if (!obj.$ref || typeof obj.$ref !== "string" || !obj.$ref.startsWith("#/")) {
    return obj;
  }
  const parts = obj.$ref
    .slice(2)
    .split("/")
    .map(p => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur = spec;
  for (const part of parts) {
    if (cur && typeof cur === "object" && part in cur) {
      cur = cur[part];
    } else {
      return obj;
    }
  }
  return cur;
}

function synthesizeExample(spec, rawSchema, propName, depth) {
  const level = depth || 0;
  if (level > 6 || !rawSchema) return null;
  const schema = resolveRef(spec, rawSchema) || {};
  if (schema.example !== undefined) return schema.example;
  if (schema.default !== undefined) return schema.default;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return schema.enum[0];

  const type = schema.type || (schema.properties ? "object" : "string");
  if (type === "object") {
    const out = {};
    if (schema.properties) {
      Object.keys(schema.properties).forEach(k => {
        out[k] = synthesizeExample(spec, schema.properties[k], k, level + 1);
      });
    } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
      out.key = synthesizeExample(spec, schema.additionalProperties, "key", level + 1);
    }
    return out;
  }
  if (type === "array") {
    return [synthesizeExample(spec, schema.items || { type: "string" }, propName, level + 1)];
  }
  if (type === "integer" || type === "number") {
    return schema.minimum !== undefined ? schema.minimum : 0;
  }
  if (type === "boolean") {
    return false;
  }
  if (schema.format === "date-time") return "2026-01-01T00:00:00Z";
  if (schema.format === "uuid") return "00000000-0000-0000-0000-000000000000";
  const lower = (propName || "").toLowerCase();
  if (lower === "number" || lower === "account") return "+15551234567";
  if (lower === "recipient" || lower === "recipients") return "+15559876543";
  if (lower === "message") return "Hello from Signal API";
  if (lower === "id") return "id_123";
  return "string";
}

function getMediaExample(spec, mediaObj, fallbackName) {
  if (!mediaObj) return undefined;
  if (mediaObj.example !== undefined) return mediaObj.example;
  if (mediaObj.examples && typeof mediaObj.examples === "object") {
    const firstKey = Object.keys(mediaObj.examples)[0];
    if (firstKey) {
      const ex = resolveRef(spec, mediaObj.examples[firstKey]);
      if (ex && ex.value !== undefined) return ex.value;
    }
  }
  if (mediaObj.schema) {
    return synthesizeExample(spec, mediaObj.schema, fallbackName || "");
  }
  return undefined;
}

function toPythonLiteral(val, indentLevel) {
  const indent = "    ".repeat(indentLevel);
  const childIndent = "    ".repeat(indentLevel + 1);
  if (val === null || val === undefined) return "None";
  if (typeof val === "boolean") return val ? "True" : "False";
  if (typeof val === "number") return String(val);
  if (typeof val === "string") return JSON.stringify(val);
  if (Array.isArray(val)) {
    if (val.length === 0) return "[]";
    const items = val.map(v => childIndent + toPythonLiteral(v, indentLevel + 1));
    return "[\n" + items.join(",\n") + "\n" + indent + "]";
  }
  if (typeof val === "object") {
    const keys = Object.keys(val);
    if (keys.length === 0) return "{}";
    const entries = keys.map(k => childIndent + JSON.stringify(k) + ": " + toPythonLiteral(val[k], indentLevel + 1));
    return "{\n" + entries.join(",\n") + "\n" + indent + "}";
  }
  return String(val);
}

function shellSingleQuote(str) {
  return "'" + String(str).replace(/'/g, "'\\''") + "'";
}

function formatHttpWire(req) {
  const lines = [req.method + " " + req.pathWithQuery + " HTTP/1.1", "Host: " + req.host];
  Object.keys(req.headers).forEach(k => {
    lines.push(k + ": " + req.headers[k]);
  });
  if (req.bodyText !== null) {
    const byteLen = new TextEncoder().encode(req.bodyText).length;
    lines.push("Content-Length: " + byteLen);
    lines.push("");
    lines.push(req.bodyText);
  }
  return lines.join("\n");
}

function formatCurl(req) {
  const parts = ["curl -X " + req.method + ' "' + req.url + '"'];
  Object.keys(req.headers).forEach(k => {
    parts.push('  -H "' + k + ": " + req.headers[k] + '"');
  });
  if (req.bodyText !== null) {
    parts.push("  -d " + shellSingleQuote(req.bodyText));
  }
  return parts.join(" \\\n");
}

function formatHttpie(req) {
  const parts = ["http " + req.method + ' "' + req.url + '"'];
  Object.keys(req.headers).forEach(k => {
    parts.push('  "' + k + ":" + req.headers[k] + '"');
  });
  if (req.bodyObj !== undefined) {
    parts.push("  --raw " + shellSingleQuote(JSON.stringify(req.bodyObj)));
  }
  return parts.join(" \\\n");
}

function formatFetch(req) {
  const headerKeys = Object.keys(req.headers);
  const opts = ['  method: "' + req.method + '"'];
  if (headerKeys.length > 0) {
    const hLines = headerKeys.map(k => '    "' + k + '": ' + JSON.stringify(req.headers[k]));
    opts.push("  headers: {\n" + hLines.join(",\n") + "\n  }");
  }
  if (req.bodyObj !== undefined) {
    const indented = JSON.stringify(req.bodyObj, null, 2).replace(/\n/g, "\n  ");
    opts.push("  body: JSON.stringify(" + indented + ")");
  }
  const lines = [
    'const response = await fetch("' + req.url + '", {',
    opts.join(",\n"),
    "});"
  ];
  if (req.expectsNoContent) {
    lines.push("console.log(response.status);");
  } else {
    lines.push("const data = await response.json();");
  }
  return lines.join("\n");
}

function formatPython(req) {
  const headerKeys = Object.keys(req.headers).filter(k => k.toLowerCase() !== "content-type");
  const args = ['    "' + req.url + '"'];
  if (headerKeys.length > 0) {
    const hObj = {};
    headerKeys.forEach(k => { hObj[k] = req.headers[k]; });
    args.push("    headers=" + toPythonLiteral(hObj, 1));
  }
  if (req.bodyObj !== undefined) {
    args.push("    json=" + toPythonLiteral(req.bodyObj, 1));
  }
  return [
    "import requests",
    "",
    "response = requests." + req.method.toLowerCase() + "(",
    args.join(",\n") + ",",
    ")",
    "print(response.status_code, response.text)"
  ].join("\n");
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }
  const prev = btn.textContent;
  btn.textContent = "Copied!";
  setTimeout(() => { btn.textContent = prev; }, 1500);
}

function buildFieldInput(name, prop, isRequired, paramIn) {
  const group = document.createElement("div");
  group.className = "field-group";

  const label = document.createElement("label");
  label.className = "field-label";
  label.textContent = name;
  if (paramIn) {
    const tag = document.createElement("span");
    tag.className = "param-in";
    tag.textContent = paramIn;
    label.appendChild(tag);
  }
  if (isRequired) {
    const req = document.createElement("span");
    req.className = "field-req";
    req.textContent = "*";
    label.appendChild(req);
  }
  group.appendChild(label);

  const schemaType = prop.type || "string";
  let inputEl;

  if (schemaType === "boolean" && paramIn === "query") {
    inputEl = document.createElement("select");
    [["", "-- any --"], ["true", "true"], ["false", "false"]].forEach(([val, text]) => {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = text;
      inputEl.appendChild(opt);
    });
    group.appendChild(inputEl);
  } else if (schemaType === "boolean") {
    const checkLabel = document.createElement("label");
    checkLabel.className = "field-check";
    inputEl = document.createElement("input");
    inputEl.type = "checkbox";
    if (prop.default === true) inputEl.checked = true;
    const span = document.createElement("span");
    span.textContent = prop.description || "true / false";
    checkLabel.append(inputEl, span);
    group.appendChild(checkLabel);
  } else if (Array.isArray(prop.enum)) {
    inputEl = document.createElement("select");
    const emptyOpt = document.createElement("option");
    emptyOpt.value = "";
    emptyOpt.textContent = "-- select --";
    inputEl.appendChild(emptyOpt);
    prop.enum.forEach(v => {
      const opt = document.createElement("option");
      opt.value = v;
      opt.textContent = v;
      inputEl.appendChild(opt);
    });
    group.appendChild(inputEl);
  } else if (schemaType === "integer" || schemaType === "number") {
    inputEl = document.createElement("input");
    inputEl.type = "number";
    inputEl.placeholder = prop.example !== undefined ? String(prop.example) : (prop.description || "");
    if (prop.minimum !== undefined) inputEl.min = String(prop.minimum);
    if (prop.maximum !== undefined) inputEl.max = String(prop.maximum);
    group.appendChild(inputEl);
  } else if (name === "message" || name === "avatar") {
    inputEl = document.createElement("textarea");
    inputEl.placeholder = prop.example !== undefined ? String(prop.example) : (prop.description || "");
    group.appendChild(inputEl);
  } else {
    inputEl = document.createElement("input");
    inputEl.type = name === "admin_key" ? "password" : "text";
    if (name === "admin_key") {
      inputEl.autocomplete = "off";
    }
    if (schemaType === "array") {
      const ex = Array.isArray(prop.example) ? prop.example.join(", ") : "";
      inputEl.placeholder = ex ? "comma-separated, e.g. " + ex : "comma-separated values";
    } else {
      inputEl.placeholder = prop.example !== undefined ? String(prop.example) : (prop.description || "");
    }
    group.appendChild(inputEl);
  }

  return { group, inputEl, schemaType };
}

function buildTryPanel(spec, pathStr, method, op, onInputChange) {
  const panel = document.createElement("div");
  panel.className = "try-panel";

  const grid = document.createElement("div");
  grid.className = "try-grid";

  const pathInputs = [];
  const queryInputs = [];
  const params = Array.isArray(op.parameters) ? op.parameters : [];
  params.forEach(rawParam => {
    const param = resolveRef(spec, rawParam);
    if (!param || (param.in !== "path" && param.in !== "query")) return;
    const schema = resolveRef(spec, param.schema) || { type: "string" };
    const prop = {
      type: schema.type || "string",
      description: param.description || "",
      example: param.example !== undefined ? param.example : schema.example,
      enum: schema.enum,
      minimum: schema.minimum,
      maximum: schema.maximum
    };
    const { group, inputEl, schemaType } = buildFieldInput(param.name, prop, Boolean(param.required), param.in);
    grid.appendChild(group);
    const entry = { name: param.name, schema, schemaType, required: Boolean(param.required), inputEl };
    if (param.in === "path") {
      pathInputs.push(entry);
    } else {
      queryInputs.push(entry);
    }
  });

  const bodyInputs = [];
  const reqBody = resolveRef(spec, op.requestBody);
  const jsonContent = reqBody && reqBody.content && reqBody.content["application/json"];
  const bodySchema = jsonContent && resolveRef(spec, jsonContent.schema);
  if (bodySchema && bodySchema.properties) {
    const reqSet = new Set(Array.isArray(bodySchema.required) ? bodySchema.required : []);
    Object.keys(bodySchema.properties).forEach(propName => {
      const prop = resolveRef(spec, bodySchema.properties[propName]) || {};
      const { group, inputEl, schemaType } = buildFieldInput(propName, prop, reqSet.has(propName));
      grid.appendChild(group);
      bodyInputs.push({ name: propName, prop, schemaType, required: reqSet.has(propName), inputEl });
    });
  }

  const allInputs = [...pathInputs, ...queryInputs, ...bodyInputs];
  allInputs.forEach(item => {
    const evt = (item.inputEl.tagName === "SELECT" || item.inputEl.type === "checkbox") ? "change" : "input";
    item.inputEl.addEventListener(evt, () => {
      if (onInputChange) onInputChange();
    });
  });

  if (grid.children.length > 0) {
    panel.appendChild(grid);
  }

  const footer = document.createElement("div");
  footer.className = "try-footer";

  const execBtn = document.createElement("button");
  execBtn.type = "button";
  execBtn.className = "btn-primary";
  execBtn.textContent = "Execute " + method.toUpperCase();
  footer.appendChild(execBtn);

  if (pathInputs.length > 0 || bodyInputs.length > 0) {
    const fillBtn = document.createElement("button");
    fillBtn.type = "button";
    fillBtn.className = "btn-secondary";
    fillBtn.textContent = "Fill Example";
    fillBtn.addEventListener("click", () => {
      pathInputs.forEach(p => {
        const ex = synthesizeExample(spec, p.schema, p.name);
        if (ex !== null && ex !== undefined) p.inputEl.value = String(ex);
      });
      const exBody = jsonContent ? getMediaExample(spec, jsonContent, "") : undefined;
      if (exBody && typeof exBody === "object") {
        bodyInputs.forEach(f => {
          if (!(f.name in exBody)) return;
          const val = exBody[f.name];
          if (f.schemaType === "boolean") {
            f.inputEl.checked = Boolean(val);
          } else if (f.schemaType === "array" && Array.isArray(val)) {
            f.inputEl.value = val.every(v => typeof v !== "object") ? val.join(", ") : JSON.stringify(val);
          } else if (val !== null && val !== undefined) {
            f.inputEl.value = typeof val === "object" ? JSON.stringify(val) : String(val);
          }
        });
      }
      if (onInputChange) onInputChange();
    });
    footer.appendChild(fillBtn);
  }

  const note = document.createElement("span");
  note.style.fontSize = "12px";
  note.style.color = "var(--text-muted)";
  if (Array.isArray(op.security) && op.security.length === 0) {
    note.textContent = "Public endpoint (no auth required)";
  } else {
    note.textContent = "Uses Authorization: Bearer key from top bar";
  }
  footer.appendChild(note);
  panel.appendChild(footer);

  const respBox = document.createElement("div");
  respBox.className = "resp-box";

  const respMeta = document.createElement("div");
  respMeta.className = "resp-meta";
  const statusPill = document.createElement("span");
  statusPill.className = "status-pill";
  const timingEl = document.createElement("span");
  timingEl.style.color = "var(--text-muted)";
  const useTokenBtn = document.createElement("button");
  useTokenBtn.type = "button";
  useTokenBtn.className = "btn-secondary";
  useTokenBtn.style.padding = "3px 8px";
  useTokenBtn.style.fontSize = "11px";
  useTokenBtn.style.marginLeft = "auto";
  useTokenBtn.style.display = "none";
  useTokenBtn.textContent = "Use token in Explorer";
  respMeta.append(statusPill, timingEl, useTokenBtn);

  const respPre = document.createElement("pre");
  respBox.append(respMeta, respPre);
  panel.appendChild(respBox);

  function buildRequestData(useExample) {
    const host = window.location.host || "localhost:8080";
    const origin = window.location.origin || ("http://" + host);
    const upperMethod = method.toUpperCase();
    const requiresAuth = !(Array.isArray(op.security) && op.security.length === 0);
    const activeToken = getActiveToken();
    const expectsNoContent = Boolean(op.responses && op.responses["204"] && !op.responses["200"] && !op.responses["201"]);

    let targetPath = pathStr;
    pathInputs.forEach(p => {
      if (useExample) {
        const ex = synthesizeExample(spec, p.schema, p.name);
        targetPath = targetPath.replace("{" + p.name + "}", encodeURIComponent(String(ex)));
      } else {
        const val = p.inputEl.value.trim();
        if (val) {
          targetPath = targetPath.replace("{" + p.name + "}", encodeURIComponent(val));
        }
      }
    });

    const qs = new URLSearchParams();
    if (!useExample) {
      queryInputs.forEach(q => {
        const val = q.inputEl.value.trim();
        if (val) qs.set(q.name, val);
      });
    }
    const queryStr = qs.toString();
    const pathWithQuery = targetPath + (queryStr ? "?" + queryStr : "");

    let bodyObj;
    if (bodySchema) {
      if (useExample) {
        bodyObj = getMediaExample(spec, jsonContent, "");
      } else {
        const payload = {};
        bodyInputs.forEach(f => {
          if (f.schemaType === "boolean") {
            if (f.inputEl.checked) payload[f.name] = true;
            return;
          }
          const raw = f.inputEl.value.trim();
          if (!raw) return;
          if (f.schemaType === "integer" || f.schemaType === "number") {
            const num = Number(raw);
            payload[f.name] = Number.isNaN(num) ? raw : num;
          } else if (f.schemaType === "array") {
            if (raw.startsWith("[")) {
              try {
                payload[f.name] = JSON.parse(raw);
              } catch (_) {
                payload[f.name] = [raw];
              }
            } else {
              payload[f.name] = raw.split(",").map(s => s.trim()).filter(Boolean);
            }
          } else {
            payload[f.name] = raw;
          }
        });
        bodyObj = payload;
      }
    }

    const headers = {};
    if (requiresAuth) {
      headers["Authorization"] = "Bearer " + (activeToken || "<YOUR_API_KEY>");
    }
    const bodyText = bodyObj !== undefined ? JSON.stringify(bodyObj, null, 2) : null;
    if (bodyText !== null) {
      headers["Content-Type"] = "application/json";
    }

    return {
      method: upperMethod,
      host,
      pathWithQuery,
      url: origin + pathWithQuery,
      headers,
      bodyObj,
      bodyText,
      expectsNoContent
    };
  }

  execBtn.addEventListener("click", async () => {
    let targetPath = pathStr;
    for (const p of pathInputs) {
      const val = p.inputEl.value.trim();
      if (p.required && !val) {
        statusPill.className = "status-pill status-err";
        statusPill.textContent = "Validation Error";
        timingEl.textContent = "";
        respPre.textContent = "Missing required path parameter: " + p.name;
        respBox.classList.add("open");
        return;
      }
      targetPath = targetPath.replace("{" + p.name + "}", encodeURIComponent(val));
    }

    const qs = new URLSearchParams();
    for (const q of queryInputs) {
      const val = q.inputEl.value.trim();
      if (!val) {
        if (q.required) {
          statusPill.className = "status-pill status-err";
          statusPill.textContent = "Validation Error";
          timingEl.textContent = "";
          respPre.textContent = "Missing required query parameter: " + q.name;
          respBox.classList.add("open");
          return;
        }
        continue;
      }
      qs.set(q.name, val);
    }
    const queryStr = qs.toString();
    if (queryStr) {
      targetPath += "?" + queryStr;
    }

    const headers = {};
    const requiresAuth = !(Array.isArray(op.security) && op.security.length === 0);
    const activeToken = getActiveToken();
    if (requiresAuth && activeToken) {
      headers["Authorization"] = "Bearer " + activeToken;
    }

    const fetchOpts = { method: method.toUpperCase(), headers };

    if (bodySchema) {
      const payload = {};
      for (const f of bodyInputs) {
        if (f.schemaType === "boolean") {
          if (f.inputEl.checked) {
            payload[f.name] = true;
          }
          continue;
        }
        const raw = f.inputEl.value.trim();
        if (!raw) {
          if (f.required) {
            statusPill.className = "status-pill status-err";
            statusPill.textContent = "Validation Error";
            timingEl.textContent = "";
            respPre.textContent = "Missing required field: " + f.name;
            respBox.classList.add("open");
            return;
          }
          continue;
        }
        if (f.schemaType === "integer" || f.schemaType === "number") {
          const num = Number(raw);
          if (Number.isNaN(num)) {
            statusPill.className = "status-pill status-err";
            statusPill.textContent = "Validation Error";
            timingEl.textContent = "";
            respPre.textContent = "Field '" + f.name + "' must be a valid number.";
            respBox.classList.add("open");
            return;
          }
          payload[f.name] = num;
        } else if (f.schemaType === "array") {
          if (raw.startsWith("[")) {
            try {
              payload[f.name] = JSON.parse(raw);
            } catch (_) {
              statusPill.className = "status-pill status-err";
              statusPill.textContent = "Validation Error";
              timingEl.textContent = "";
              respPre.textContent = "Invalid JSON array in field '" + f.name + "'.";
              respBox.classList.add("open");
              return;
            }
          } else {
            payload[f.name] = raw.split(",").map(s => s.trim()).filter(Boolean);
          }
        } else {
          payload[f.name] = raw;
        }
      }
      headers["Content-Type"] = "application/json";
      fetchOpts.body = JSON.stringify(payload);
    }

    execBtn.disabled = true;
    const started = performance.now();
    try {
      const res = await fetch(targetPath, fetchOpts);
      const elapsed = Math.round(performance.now() - started);
      const text = await res.text();
      let formatted = text;
      let parsedJson = null;
      if (text) {
        try {
          parsedJson = JSON.parse(text);
          formatted = JSON.stringify(parsedJson, null, 2);
        } catch (_) {}
      } else {
        formatted = "(empty response body)";
      }

      if (res.ok && parsedJson && typeof parsedJson.token === "string" && parsedJson.token) {
        const returnedToken = parsedJson.token;
        useTokenBtn.style.display = "inline-block";
        useTokenBtn.onclick = () => {
          const input = document.getElementById("apiKeyInput");
          if (input) input.value = returnedToken;
          setExplorerToken(returnedToken);
          useTokenBtn.textContent = "Applied!";
          setTimeout(() => { useTokenBtn.textContent = "Use token in Explorer"; }, 1500);
        };
      } else {
        useTokenBtn.style.display = "none";
      }

      statusPill.className = "status-pill " + (res.ok ? "status-ok" : "status-err");
      statusPill.textContent = res.status + " " + res.statusText;
      timingEl.textContent = elapsed + " ms";
      respPre.textContent = formatted;
      respBox.classList.add("open");
    } catch (err) {
      statusPill.className = "status-pill status-err";
      statusPill.textContent = "Network Error";
      timingEl.textContent = "";
      respPre.textContent = String(err);
      respBox.classList.add("open");
    } finally {
      execBtn.disabled = false;
    }
  });

  return { panel, buildRequestData };
}

function wireTabKeyboard(buttons, onSelect) {
  buttons.forEach((btn, idx) => {
    btn.addEventListener("keydown", e => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      e.preventDefault();
      const next = e.key === "ArrowRight"
        ? (idx + 1) % buttons.length
        : (idx - 1 + buttons.length) % buttons.length;
      buttons[next].focus();
      onSelect(next);
    });
  });
}

const SNIPPET_TABS = [
  { id: "http", label: "HTTP", format: formatHttpWire },
  { id: "curl", label: "cURL", format: formatCurl },
  { id: "httpie", label: "HTTPie", format: formatHttpie },
  { id: "fetch", label: "Fetch", format: formatFetch },
  { id: "python", label: "Python", format: formatPython }
];

function buildSnippetBox(buildRequestData) {
  const box = document.createElement("div");
  box.className = "snippet-box";

  const bar = document.createElement("div");
  bar.className = "box-bar";

  const barLeft = document.createElement("div");
  barLeft.className = "box-bar-left";

  const title = document.createElement("span");
  title.className = "box-title";
  title.textContent = "Request";

  const modeBadge = document.createElement("span");
  modeBadge.className = "mode-badge";
  modeBadge.textContent = "Example";

  const tabList = document.createElement("div");
  tabList.className = "tab-list";
  tabList.setAttribute("role", "tablist");
  tabList.setAttribute("aria-label", "Request snippet format");

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "copy-btn";
  copyBtn.textContent = "Copy";

  const pre = document.createElement("pre");
  pre.className = "snippet-pre";
  pre.setAttribute("role", "tabpanel");

  let activeIdx = 0;
  let isLive = false;

  const buttons = SNIPPET_TABS.map((tab, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "tab-btn";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", idx === 0 ? "true" : "false");
    btn.tabIndex = idx === 0 ? 0 : -1;
    btn.textContent = tab.label;
    btn.addEventListener("click", () => selectTab(idx));
    tabList.appendChild(btn);
    return btn;
  });

  function render() {
    const req = buildRequestData(!isLive);
    pre.textContent = SNIPPET_TABS[activeIdx].format(req);
    modeBadge.textContent = isLive ? "Live" : "Example";
    modeBadge.className = isLive ? "mode-badge live" : "mode-badge";
  }

  function selectTab(idx) {
    activeIdx = idx;
    buttons.forEach((b, i) => {
      b.setAttribute("aria-selected", i === idx ? "true" : "false");
      b.tabIndex = i === idx ? 0 : -1;
    });
    render();
  }

  wireTabKeyboard(buttons, selectTab);

  copyBtn.addEventListener("click", () => {
    copyText(pre.textContent, copyBtn);
  });

  barLeft.append(title, modeBadge, tabList);
  bar.append(barLeft, copyBtn);
  box.append(bar, pre);

  render();
  snippetRefreshers.push(render);

  return {
    box,
    setLive(live) {
      isLive = Boolean(live);
      render();
    },
    refresh: render
  };
}

function buildExampleResponses(spec, op) {
  const responses = op.responses || {};
  const codes = Object.keys(responses);
  if (codes.length === 0) return null;

  const box = document.createElement("div");
  box.className = "ex-resp-box";

  const bar = document.createElement("div");
  bar.className = "box-bar";

  const barLeft = document.createElement("div");
  barLeft.className = "box-bar-left";

  const title = document.createElement("span");
  title.className = "box-title";
  title.textContent = "Example Response";

  const tabList = document.createElement("div");
  tabList.className = "tab-list";
  tabList.setAttribute("role", "tablist");
  tabList.setAttribute("aria-label", "Response status codes");

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "copy-btn";
  copyBtn.textContent = "Copy";

  const body = document.createElement("div");
  body.className = "ex-resp-body";
  body.setAttribute("role", "tabpanel");

  const descEl = document.createElement("div");
  descEl.className = "ex-resp-desc";

  const pre = document.createElement("pre");
  body.append(descEl, pre);

  let activeIdx = 0;

  function renderCode(idx) {
    const code = codes[idx];
    const resp = resolveRef(spec, responses[code]) || {};
    descEl.textContent = code + (resp.description ? " — " + resp.description : "");
    const jsonMedia = resp.content && resp.content["application/json"];
    if (jsonMedia) {
      const ex = getMediaExample(spec, jsonMedia, "");
      if (ex !== undefined) {
        pre.textContent = JSON.stringify(ex, null, 2);
        pre.style.display = "block";
        copyBtn.style.display = "inline-block";
        return;
      }
    }
    pre.textContent = "(empty response body)";
    pre.style.display = "block";
    copyBtn.style.display = "none";
  }

  const buttons = codes.map((code, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    let cls = "tab-btn";
    if (code.startsWith("2")) cls += " status-tab-2xx";
    else if (code.startsWith("4")) cls += " status-tab-4xx";
    else if (code.startsWith("5")) cls += " status-tab-5xx";
    btn.className = cls;
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", idx === 0 ? "true" : "false");
    btn.tabIndex = idx === 0 ? 0 : -1;
    btn.textContent = code;
    btn.addEventListener("click", () => selectTab(idx));
    tabList.appendChild(btn);
    return btn;
  });

  function selectTab(idx) {
    activeIdx = idx;
    buttons.forEach((b, i) => {
      b.setAttribute("aria-selected", i === idx ? "true" : "false");
      b.tabIndex = i === idx ? 0 : -1;
    });
    renderCode(idx);
  }

  wireTabKeyboard(buttons, selectTab);

  copyBtn.addEventListener("click", () => {
    copyText(pre.textContent, copyBtn);
  });

  barLeft.append(title, tabList);
  bar.append(barLeft, copyBtn);
  box.append(bar, body);

  renderCode(0);
  return box;
}

async function loadSpec() {
  const container = document.getElementById("endpoints");
  try {
    const res = await fetch("/openapi.json");
    const spec = await res.json();
    if (spec.info) {
      document.getElementById("api-title").textContent = spec.info.title || "Signal CLI REST API";
      document.getElementById("api-desc").textContent = spec.info.description || "";
    }
    const paths = spec.paths || {};
    Object.keys(paths).forEach(pathStr => {
      const methods = paths[pathStr];
      Object.keys(methods).forEach(method => {
        const op = methods[method];
        const card = document.createElement("div");
        card.className = "endpoint";

        const header = document.createElement("div");
        header.className = "ep-header";

        const badge = document.createElement("span");
        badge.className = "method method-" + method.toLowerCase();
        badge.textContent = method;

        const pathEl = document.createElement("span");
        pathEl.className = "path";
        pathEl.textContent = pathStr;

        const sumEl = document.createElement("span");
        sumEl.className = "summary";
        sumEl.textContent = op.summary || "";

        const actions = document.createElement("div");
        actions.className = "ep-actions";
        const tryBtn = document.createElement("button");
        tryBtn.type = "button";
        tryBtn.className = "btn-secondary";
        tryBtn.style.padding = "5px 10px";
        tryBtn.style.fontSize = "12px";
        tryBtn.textContent = "Try it out";
        actions.appendChild(tryBtn);

        header.append(badge, pathEl, sumEl, actions);
        card.appendChild(header);

        if (op.description) {
          const desc = document.createElement("div");
          desc.className = "desc";
          desc.textContent = op.description;
          card.appendChild(desc);
        }

        let snippetCtrl = null;
        const { panel: tryPanel, buildRequestData } = buildTryPanel(spec, pathStr, method, op, () => {
          if (snippetCtrl) snippetCtrl.refresh();
        });
        snippetCtrl = buildSnippetBox(buildRequestData);

        tryBtn.addEventListener("click", () => {
          const isOpen = tryPanel.classList.toggle("open");
          tryBtn.textContent = isOpen ? "Hide" : "Try it out";
          snippetCtrl.setLive(isOpen);
        });
        card.appendChild(tryPanel);

        const inspector = document.createElement("div");
        inspector.className = "ep-inspector";
        inspector.appendChild(snippetCtrl.box);

        const exRespBox = buildExampleResponses(spec, op);
        if (exRespBox) {
          inspector.appendChild(exRespBox);
        }
        card.appendChild(inspector);

        if (op.requestBody || op.parameters) {
          const details = document.createElement("details");
          details.className = "schema-details";
          const summary = document.createElement("summary");
          summary.textContent = "View OpenAPI Schema";
          const pre = document.createElement("pre");
          pre.textContent = JSON.stringify({
            parameters: op.parameters,
            requestBody: resolveRef(spec, op.requestBody)
          }, null, 2);
          details.append(summary, pre);
          card.appendChild(details);
        }

        container.appendChild(card);
      });
    });
  } catch (err) {
    container.textContent = "Failed to load /openapi.json";
  }
}

window.addEventListener("DOMContentLoaded", () => {
  const apiKeyInput = document.getElementById("apiKeyInput");
  const toggleBtn = document.getElementById("toggleKeyVisBtn");
  const clearBtn = document.getElementById("clearKeyBtn");

  if (apiKeyInput) {
    apiKeyInput.addEventListener("input", () => setExplorerToken(apiKeyInput.value));
  }
  if (toggleBtn && apiKeyInput) {
    toggleBtn.addEventListener("click", () => {
      const hidden = apiKeyInput.type === "password";
      apiKeyInput.type = hidden ? "text" : "password";
      toggleBtn.textContent = hidden ? "Hide" : "Show";
    });
  }
  if (clearBtn && apiKeyInput) {
    clearBtn.addEventListener("click", () => {
      apiKeyInput.value = "";
      apiKeyInput.type = "password";
      if (toggleBtn) toggleBtn.textContent = "Show";
      setExplorerToken("");
    });
  }

  loadSpec();
});
