'use strict';
// ST2 Repo & GitHub Actions Security Auditor — zero-dependency Node 20 action. https://swarajt2.github.io/

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'bun.lock',
  'poetry.lock',
  'pipfile.lock',
  'uv.lock',
  'go.sum',
  'cargo.lock',
]);

const SOURCE_EXTENSIONS = /\.(js|mjs|cjs|ts|tsx|jsx|py|go|sh|bash|toml|ya?ml|json|conf|env)$/i;
const HIGH_PRIORITY_FILE = /(^|\/)(\.env(\.[^/]+)?|dockerfile(\.[^/]+)?|package\.json|wrangler\.toml|nginx\.conf|docker-compose[^/]*\.ya?ml|\.npmrc|\.pypirc)$/i;

const SECRET_RULES = [
  {
    ruleId: 'SECRET_AWS_ACCESS_KEY',
    severity: 'critical',
    label: 'AWS Access Key ID',
    regex: /\b(AKIA[0-9A-Z]{16})\b/g,
    remediation: 'Revoke and rotate the AWS IAM access key immediately, move credentials to environment secrets, and scrub git history.',
  },
  {
    ruleId: 'SECRET_STRIPE_LIVE_KEY',
    severity: 'critical',
    label: 'Stripe Live API Key',
    regex: /\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b/g,
    remediation: 'Roll the Stripe live secret key in the Stripe Dashboard immediately and load it exclusively via runtime secret stores.',
  },
  {
    ruleId: 'SECRET_GITHUB_TOKEN',
    severity: 'critical',
    label: 'GitHub Personal/App Access Token',
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    remediation: 'Revoke the exposed GitHub token in Developer Settings and use short-lived GITHUB_TOKEN or OIDC in workflows.',
  },
  {
    ruleId: 'SECRET_ANTHROPIC_KEY',
    severity: 'critical',
    label: 'Anthropic API Key',
    regex: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/g,
    remediation: 'Revoke the Anthropic key immediately and inject API keys through environment variables or secret managers.',
  },
  {
    ruleId: 'SECRET_OPENAI_KEY',
    severity: 'critical',
    label: 'OpenAI API Key',
    regex: /\b(sk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{24,})\b/g,
    remediation: 'Revoke the OpenAI key in the OpenAI platform dashboard and store secrets outside version control.',
  },
  {
    ruleId: 'SECRET_GROQ_KEY',
    severity: 'critical',
    label: 'Groq API Key',
    regex: /\b(gsk_[A-Za-z0-9]{20,})\b/g,
    remediation: 'Revoke the Groq API key and move it to a secure environment secret store.',
  },
  {
    ruleId: 'SECRET_PRIVATE_KEY',
    severity: 'critical',
    label: 'Private Key Material',
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)/g,
    remediation: 'Remove private keys from the repository, revoke/reissue associated certificates or SSH keys, and purge git history.',
  },
];

function parseRepoSlug(raw) {
  let s = String(raw || '').trim();
  if (!s) return null;
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      if (!/(^|\.)github\.com$/i.test(u.hostname)) return null;
      s = u.pathname.replace(/^\/+/, '');
    } catch {
      return null;
    }
  }
  s = s.replace(/\.git$/i, '').replace(/^\/+|\/+$/g, '');
  const parts = s.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0];
  const repo = parts[1];
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) return null;
  return { owner, repo, fullName: `${owner}/${repo}` };
}

function redactSecret(rawValue) {
  const s = String(rawValue || '').trim();
  if (!s) return '***';
  if (s.startsWith('-----BEGIN')) return '-----BEGIN ***PRIVATE KEY-----';
  const keep = Math.min(6, Math.max(3, Math.floor(s.length * 0.2)));
  return `${s.slice(0, keep)}***`;
}

function isPlaceholderValue(val) {
  const s = String(val || '').trim().replace(/^['"]|['"]$/g, '');
  if (!s || s.length < 6) return true;
  if (/^(your[_-]|example|changeme|placeholder|dummy|test[_-]?key|xxx+|000+|\$\{|<[^>]+>)/i.test(s)) {
    return true;
  }
  return false;
}

function auditWorkflowContent(filePath, content) {
  const findings = [];
  const text = String(content || '');
  if (!text.trim()) return findings;

  const hasPrTarget = /\bpull_request_target\b/.test(text);
  const hasCheckout = /actions\/checkout@/i.test(text);
  const hasPrHeadRef = /\bgithub\.event\.pull_request\.head\.(sha|ref)\b|\bgithub\.head_ref\b/.test(text);

  if (hasPrTarget && hasCheckout && hasPrHeadRef) {
    findings.push({
      file: filePath,
      severity: 'critical',
      ruleId: 'GHA_PRT_CHECKOUT',
      message: 'Workflow uses pull_request_target with checkout of untrusted PR head ref/sha, risking secret theft and repo write compromise.',
      remediation: 'Use pull_request without write secrets for untrusted PR code, or separate privileged steps into a sanitized workflow_run workflow.',
    });
  } else if (hasPrTarget) {
    findings.push({
      file: filePath,
      severity: 'medium',
      ruleId: 'GHA_PRT_TRIGGER',
      message: 'Workflow triggers on pull_request_target, which runs in base-repo context with access to secrets and write tokens.',
      remediation: 'Verify untrusted PR code or inputs are never executed, or switch to pull_request if write tokens/secrets are unnecessary.',
    });
  }

  if (/^\s*permissions\s*:\s*write-all\b/im.test(text)) {
    findings.push({
      file: filePath,
      severity: 'high',
      ruleId: 'GHA_WRITE_ALL_PERMS',
      message: 'Workflow grants excessive top-level `permissions: write-all` to GITHUB_TOKEN.',
      remediation: 'Set `permissions: read-all` or `permissions: {}` at workflow level and grant minimal per-job permissions.',
    });
  }

  const branchRefs = [];
  const mutableTags = [];
  const usesRegex = /^\s*-?\s*uses\s*:\s*([^\s#]+)/gm;
  let m;
  while ((m = usesRegex.exec(text)) !== null) {
    const refSpec = m[1].replace(/^['"]|['"]$/g, '');
    if (refSpec.startsWith('./') || refSpec.startsWith('docker://')) continue;
    const atIdx = refSpec.lastIndexOf('@');
    if (atIdx === -1) {
      branchRefs.push(refSpec);
      continue;
    }
    const actionName = refSpec.slice(0, atIdx);
    const pin = refSpec.slice(atIdx + 1);
    if (/^(main|master|head|latest|dev|trunk)$/i.test(pin)) {
      branchRefs.push(refSpec);
    } else if (!/^[0-9a-f]{40}$/i.test(pin) && !actionName.startsWith('actions/') && !actionName.startsWith('github/')) {
      mutableTags.push(refSpec);
    }
  }

  if (branchRefs.length > 0) {
    const sample = Array.from(new Set(branchRefs)).slice(0, 4).join(', ');
    findings.push({
      file: filePath,
      severity: 'medium',
      ruleId: 'GHA_UNPINNED_ACTION',
      message: `Third-party GitHub Action pinned to mutable branch ref (${sample}) instead of an immutable 40-char commit SHA.`,
      remediation: 'Pin third-party actions to a full 40-character commit SHA (e.g., owner/action@<sha> # vX.Y.Z).',
    });
  } else if (mutableTags.length > 0) {
    const sample = Array.from(new Set(mutableTags)).slice(0, 4).join(', ');
    findings.push({
      file: filePath,
      severity: 'low',
      ruleId: 'GHA_MUTABLE_TAG_ACTION',
      message: `Third-party GitHub Action uses mutable version tag (${sample}) rather than a full commit SHA.`,
      remediation: 'Pin third-party actions to an immutable 40-character commit SHA to guard against tag hijacking.',
    });
  }

  // Detect ${{ github.event.* }} or ${{ github.head_ref }} inside run: steps
  const lines = text.split(/\r?\n/);
  const injectedExprs = [];
  let inRunBlock = false;
  let runBlockIndent = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = line.search(/\S/);

    if (inRunBlock) {
      if (indent > runBlockIndent) {
        for (const match of line.matchAll(/\$\{\{\s*(github\.event\.[^}\s]+|github\.head_ref)\s*\}\}/g)) {
          injectedExprs.push(match[1]);
        }
        continue;
      } else {
        inRunBlock = false;
      }
    }

    const runLineMatch = line.match(/^\s*-?\s*run\s*:\s*(.*)$/);
    if (runLineMatch) {
      const rest = runLineMatch[1].trim();
      if (rest === '|' || rest === '|-' || rest === '>' || rest === '>-') {
        inRunBlock = true;
        runBlockIndent = indent;
      } else {
        for (const match of rest.matchAll(/\$\{\{\s*(github\.event\.[^}\s]+|github\.head_ref)\s*\}\}/g)) {
          injectedExprs.push(match[1]);
        }
      }
    }
  }

  if (injectedExprs.length > 0) {
    const unique = Array.from(new Set(injectedExprs));
    const isHighRisk = unique.some((e) =>
      /(issue|pull_request|comment|discussion|head_commit|commits|review|head_ref|pages|workflow_run)/i.test(e)
    );
    findings.push({
      file: filePath,
      severity: isHighRisk ? 'high' : 'medium',
      ruleId: 'GHA_SCRIPT_INJECTION',
      message: `Potential shell script injection via direct interpolation of \${{ ${unique.slice(0, 3).join(', ')} }} inside a run: block.`,
      remediation: 'Assign untrusted context expressions to an intermediate env: variable and reference "$ENV_VAR" with double quotes.',
    });
  }

  return findings;
}

function scanSecretsInContent(filePath, content) {
  const findings = [];
  const text = String(content || '');
  if (!text) return findings;

  for (const rule of SECRET_RULES) {
    const matches = [];
    for (const m of text.matchAll(rule.regex)) {
      matches.push(redactSecret(m[1]));
      if (matches.length >= 3) break;
    }
    if (matches.length > 0) {
      findings.push({
        file: filePath,
        severity: rule.severity,
        ruleId: rule.ruleId,
        message: `Potential ${rule.label} detected (${Array.from(new Set(matches)).join(', ')}).`,
        remediation: rule.remediation,
      });
    }
  }

  return findings;
}

function auditFileContent(filePath, content) {
  const findings = [];
  const text = String(content || '');
  const baseName = filePath.split('/').pop()?.toLowerCase() || '';

  // 1. Secret patterns across all scanned files
  findings.push(...scanSecretsInContent(filePath, text));

  // 2. Committed .env files (excluding example/sample/template)
  if (/^\.env(\.|$)/i.test(baseName) && !/\.(example|sample|template|dist|schema)$/i.test(baseName)) {
    const sensitiveKeys = [];
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|AUTH|CREDENTIAL)[A-Z0-9_]*)\s*=\s*(.+)$/i);
      if (m && !isPlaceholderValue(m[2])) {
        sensitiveKeys.push(`${m[1]}=${redactSecret(m[2])}`);
      }
    }
    findings.push({
      file: filePath,
      severity: 'high',
      ruleId: 'COMMITTED_DOTENV_FILE',
      message: sensitiveKeys.length
        ? `Non-example .env file committed with potential credentials (${sensitiveKeys.slice(0, 3).join(', ')}).`
        : 'Non-example .env file is committed to the repository.',
      remediation: 'Add .env* to .gitignore, keep only .env.example with dummy values in git, and rotate any committed values.',
    });
  }

  // 3. Dockerfile security checks
  if (/^dockerfile(\.|$)/i.test(baseName)) {
    const fromLines = text.match(/^\s*FROM\s+([^\s#]+)/gim) || [];
    const latestImages = [];
    for (const line of fromLines) {
      const img = line.replace(/^\s*FROM\s+/i, '').trim();
      if (/^scratch$/i.test(img)) continue;
      if (/:latest$/i.test(img) || (!img.includes(':') && !img.includes('@sha256:'))) {
        latestImages.push(img);
      }
    }
    if (latestImages.length > 0) {
      findings.push({
        file: filePath,
        severity: 'medium',
        ruleId: 'DOCKER_LATEST_TAG',
        message: `Dockerfile uses unpinned or :latest base image (${latestImages.slice(0, 3).join(', ')}).`,
        remediation: 'Pin base images to an explicit version tag and/or immutable @sha256 digest.',
      });
    }

    const userDirectives = [...text.matchAll(/^\s*USER\s+([^\s#]+)/gim)].map((m) => m[1].trim());
    const lastUser = userDirectives.length ? userDirectives[userDirectives.length - 1] : null;
    if (fromLines.length > 0 && (!lastUser || /^(root|0(:0)?)$/i.test(lastUser))) {
      findings.push({
        file: filePath,
        severity: 'medium',
        ruleId: 'DOCKER_ROOT_USER',
        message: lastUser
          ? `Dockerfile explicitly sets final USER to privileged '${lastUser}'.`
          : 'Dockerfile has no non-root USER instruction; container runs as root by default.',
        remediation: 'Create and switch to a non-root user (e.g., `USER node` or `USER appuser`) before CMD/ENTRYPOINT.',
      });
    }
  }

  // 4. package.json lifecycle scripts
  if (baseName === 'package.json') {
    try {
      const pkg = JSON.parse(text);
      const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
      const riskyHooks = ['preinstall', 'install', 'postinstall', 'prepare'];
      const flagged = [];
      for (const hook of riskyHooks) {
        const cmd = scripts[hook];
        if (typeof cmd === 'string' && /\b(curl|wget|eval|powershell|pwsh|Invoke-WebRequest)\b|\|\s*(sh|bash|zsh)\b|\b(bash|sh)\s+-c\b/i.test(cmd)) {
          flagged.push(hook);
        }
      }
      if (flagged.length > 0) {
        findings.push({
          file: filePath,
          severity: 'high',
          ruleId: 'PKG_RISKY_LIFECYCLE_SCRIPT',
          message: `package.json defines risky lifecycle script(s) (${flagged.join(', ')}) invoking remote fetch or shell eval.`,
          remediation: 'Remove curl/wget/eval from npm install lifecycle scripts and ship prebuilt artifacts or explicit build commands.',
        });
      }
    } catch {}
  }

  // 5. wrangler.toml plaintext secret check
  if (baseName === 'wrangler.toml') {
    const varsSection = text.match(/\[vars\]([\s\S]*?)(\n\[|$)/i);
    if (varsSection) {
      const exposedVars = [];
      for (const line of varsSection[1].split(/\r?\n/)) {
        const m = line.match(/^\s*([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*["']([^"']+)["']/i);
        if (m && !isPlaceholderValue(m[2])) {
          exposedVars.push(`${m[1]}=${redactSecret(m[2])}`);
        }
      }
      if (exposedVars.length > 0) {
        findings.push({
          file: filePath,
          severity: 'high',
          ruleId: 'WRANGLER_PLAINTEXT_SECRET',
          message: `wrangler.toml [vars] contains potential plaintext secret(s): ${exposedVars.slice(0, 3).join(', ')}.`,
          remediation: 'Move sensitive values out of [vars] and configure them via `wrangler secret put`.',
        });
      }
    }
  }

  // 6. nginx.conf hardening checks
  if (baseName === 'nginx.conf') {
    if (/\bautoindex\s+on\s*;/i.test(text)) {
      findings.push({
        file: filePath,
        severity: 'medium',
        ruleId: 'NGINX_AUTOINDEX_ON',
        message: 'nginx.conf enables `autoindex on;`, exposing directory listings.',
        remediation: 'Set `autoindex off;` unless directory browsing is explicitly required.',
      });
    }
    if (!/\bserver_tokens\s+off\s*;/i.test(text)) {
      findings.push({
        file: filePath,
        severity: 'low',
        ruleId: 'NGINX_SERVER_TOKENS',
        message: 'nginx.conf does not disable `server_tokens off;`, disclosing Nginx version headers.',
        remediation: 'Add `server_tokens off;` inside the `http` or `server` block.',
      });
    }
  }

  return findings;
}

function computeScoreAndGrade(findings) {
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let penalty = 0;

  for (const f of findings) {
    if (f.severity === 'critical') {
      criticalCount++;
      penalty += 25;
    } else if (f.severity === 'high') {
      highCount++;
      penalty += 15;
    } else if (f.severity === 'medium') {
      mediumCount++;
      penalty += 7;
    } else {
      lowCount++;
      penalty += 3;
    }
  }

  const securityScore = Math.max(0, Math.min(100, 100 - penalty));
  let grade = 'F';
  if (securityScore >= 90) grade = 'A';
  else if (securityScore >= 80) grade = 'B';
  else if (securityScore >= 70) grade = 'C';
  else if (securityScore >= 55) grade = 'D';

  return {
    securityScore,
    grade,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    totalFindings: findings.length,
  };
}


// ---------- Local workspace runner ----------
const fs = require('node:fs');
const path = require('node:path');

const SEV_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.next', 'coverage', '.venv', '__pycache__']);
const MAX_BYTES = 512 * 1024;

function walk(root) {
  const out = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let ents = [];
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (e.isFile()) {
        out.push(path.relative(root, full).split(path.sep).join('/'));
      }
    }
  }
  return out.sort();
}

function pickFiles(paths, max) {
  const wf = paths.filter((p) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(p));
  const hi = paths.filter((p) => !wf.includes(p) && HIGH_PRIORITY_FILE.test(p));
  const src = paths.filter((p) => !wf.includes(p) && !hi.includes(p) && SOURCE_EXTENSIONS.test(p) && !/\.(lock|min\.js)$/i.test(p));
  return [...wf, ...hi, ...src].slice(0, max);
}

function esc(s) { return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A'); }
function escProp(s) { return esc(s).replace(/:/g, '%3A').replace(/,/g, '%2C'); }
function mdCell(s) { return String(s).replace(/\|/g, '\\|').replace(/\n/g, ' '); }

function runAudit(root, maxFiles) {
  const all = walk(root);
  const findings = [];
  const files = pickFiles(all, maxFiles);
  for (const f of files) {
    let buf;
    try {
      const st = fs.statSync(path.join(root, f));
      if (st.size > MAX_BYTES) continue;
      buf = fs.readFileSync(path.join(root, f), 'utf8');
    } catch { continue; }
    if (/^\.github\/workflows\//i.test(f)) findings.push(...auditWorkflowContent(f, buf));
    findings.push(...auditFileContent(f, buf));
  }
  const lower = all.map((p) => p.toLowerCase());
  if (!lower.some((p) => /^(\.github\/)?security\.md$|^docs\/security\.md$/.test(p))) {
    findings.push({ file: 'SECURITY.md', severity: 'low', ruleId: 'MISSING_SECURITY_POLICY', message: 'No SECURITY.md vulnerability disclosure policy found.', remediation: 'Add a SECURITY.md (or .github/SECURITY.md) describing how to report vulnerabilities privately.' });
  }
  const hasPkg = lower.includes('package.json');
  const hasLock = lower.some((p) => LOCKFILE_NAMES.has(p.split('/').pop()));
  if (hasPkg && !hasLock) {
    findings.push({ file: 'package.json', severity: 'low', ruleId: 'MISSING_LOCKFILE', message: 'package.json present but no dependency lockfile committed.', remediation: 'Commit package-lock.json / yarn.lock / pnpm-lock.yaml for reproducible, tamper-evident installs.' });
  }
  findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.file.localeCompare(b.file));
  return { findings, scanned: files.length, totalFiles: all.length };
}

function buildSummary(r, s, threshold) {
  const L = [];
  L.push('## 🛡️ ST2 Repo & GitHub Actions Security Audit', '');
  L.push(`**Score:** ${s.securityScore}/100 · **Grade:** ${s.grade} · Files scanned: ${r.scanned}/${r.totalFiles} · Fail threshold: \`${threshold}\``, '');
  L.push('| Critical | High | Medium | Low |', '|---:|---:|---:|---:|', `| ${s.criticalCount} | ${s.highCount} | ${s.mediumCount} | ${s.lowCount} |`, '');
  if (!r.findings.length) {
    L.push('✅ No findings.', '');
  } else {
    L.push('| Severity | Rule | File | Finding | Fix |', '|---|---|---|---|---|');
    for (const f of r.findings) L.push(`| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | \`${mdCell(f.file)}\` | ${mdCell(f.message)} | ${mdCell(f.remediation)} |`);
    L.push('');
  }
  L.push('<sub>Audited by [ST2](https://swarajt2.github.io/) — more free dev tools: [st2-mcp-server](https://github.com/swarajt2/st2-mcp-server)</sub>', '');
  return L.join('\n');
}

function main() {
  const input = (n, d) => (process.env[`INPUT_${n.toUpperCase().replace(/ /g, '_')}`] || '').trim() || d;
  const threshold = input('fail-on-severity', 'critical').toLowerCase();
  const maxFiles = Math.max(1, parseInt(input('max-files', '50'), 10) || 50);
  const root = process.env.GITHUB_WORKSPACE || process.cwd();

  const r = runAudit(root, maxFiles);
  const s = computeScoreAndGrade(r.findings);
  const summary = buildSummary(r, s, threshold);

  for (const f of r.findings) {
    const cmd = SEV_RANK[f.severity] >= 3 ? 'error' : 'warning';
    console.log(`::${cmd} file=${escProp(f.file)},title=${escProp(`${f.ruleId} (${f.severity})`)}::${esc(f.message + ' Fix: ' + f.remediation)}`);
  }
  console.log(`ST2 audit: score ${s.securityScore}/100 grade ${s.grade} — critical ${s.criticalCount}, high ${s.highCount}, medium ${s.mediumCount}, low ${s.lowCount}`);

  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + '\n');
  if (process.env.GITHUB_OUTPUT) {
    const oneLine = `Score ${s.securityScore}/100 (${s.grade}); ${s.criticalCount} critical, ${s.highCount} high, ${s.mediumCount} medium, ${s.lowCount} low`;
    fs.appendFileSync(process.env.GITHUB_OUTPUT,
      `score=${s.securityScore}\ngrade=${s.grade}\ncritical-count=${s.criticalCount}\nhigh-count=${s.highCount}\nsummary=${oneLine}\n`);
  }

  if (threshold !== 'none' && SEV_RANK[threshold]) {
    const bad = r.findings.filter((f) => SEV_RANK[f.severity] >= SEV_RANK[threshold]).length;
    if (bad > 0) {
      console.log(`::error::${bad} finding(s) at or above '${threshold}' severity.`);
      process.exitCode = 1;
    }
  }
}

main();
