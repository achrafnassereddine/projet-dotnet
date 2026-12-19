import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Key,
  Play,
  Plus,
  Terminal,
  Trash2,
} from 'lucide-react';
import { adminApi, formatDateTime } from '../../api/appApi';

const SCAN_PRESETS = {
  critique: {
    label: 'BUILD-201 · Critique (Trivy)',
    payload: {
      outil: 'Trivy',
      commitSha: '9f84c2d1e7b3a40519c8d2e6f4a1b7c9d0e2f3a4',
      branche: 'main',
      numeroBuild: 'BUILD-201',
      vulnerabilites: [
        {
          cveId: 'CVE-2024-30105',
          titre: 'Unbounded recursion in Npgsql SSL/TLS renegotiation',
          description: 'Improper TLS renegotiation handling in Npgsql allows CPU or stack exhaustion.',
          fichier: 'src/Gateway.Api/Gateway.Api.csproj',
          ligne: 18,
          package: 'Npgsql',
          recommandation: 'Upgrade Npgsql to 8.0.3 or later',
          scoreBrut: 7.5,
          gravite: 'Haute',
        },
        {
          cveId: 'SECRET-STRIPE-LIVE-001',
          titre: 'Stripe live secret key exposed in configuration template',
          description: 'A live Stripe secret API key pattern was detected in a tracked repository file.',
          fichier: 'config/payments.staging.json',
          ligne: 12,
          package: 'config/payments.staging.json',
          recommandation: 'Revoke the key in Stripe and move secrets to a vault',
          scoreBrut: 9.1,
          gravite: 'Critique',
        },
        {
          cveId: 'CWE-89-SQLI-014',
          titre: 'SQL injection from untrusted query parameter in ledger search',
          description: 'Untrusted request input is concatenated into a SQL query string without parameterization.',
          fichier: 'src/Ledger.Service/Repositories/TransactionRepository.cs',
          ligne: 87,
          package: 'src/Ledger.Service/Repositories/TransactionRepository.cs',
          recommandation: 'Use parameterized SQL commands or EF Core LINQ queries',
          scoreBrut: 8.6,
          gravite: 'Haute',
        },
      ],
    },
  },
  sain: {
    label: 'BUILD-202 · Faible risque (Semgrep)',
    payload: {
      outil: 'Semgrep',
      commitSha: '4c21a9e0f5b781239d0c4e8a6b2f109d3e5a7c11',
      branche: 'feature/audit-polish',
      numeroBuild: 'BUILD-202',
      vulnerabilites: [
        {
          cveId: 'CWE-200-INFO-004',
          titre: 'Verbose debug header enabled in development profile',
          description: 'A non-sensitive diagnostic header is emitted in local development builds.',
          fichier: 'src/Api/Startup.cs',
          ligne: 54,
          package: 'src/Api/Startup.cs',
          recommandation: 'Disable diagnostic headers outside Development environment',
          scoreBrut: 2.8,
          gravite: 'Faible',
        },
      ],
    },
  },
  secret: {
    label: 'BUILD-203 · Fuite Secret (Gitleaks)',
    payload: {
      outil: 'Gitleaks',
      commitSha: '7d12f8a3c9e40b6125f3a9d7c8e01234abcd5678',
      branche: 'hotfix/payment-webhook',
      numeroBuild: 'BUILD-203',
      vulnerabilites: [
        {
          cveId: 'SECRET-AWS-ACCESS-009',
          titre: 'AWS IAM access key committed in deployment script',
          description: 'Hardcoded cloud credentials discovered during pre-merge Gitleaks scan.',
          fichier: 'deploy/publish-prod.sh',
          ligne: 29,
          package: 'deploy/publish-prod.sh',
          recommandation: 'Rotate IAM key immediately and inject via OIDC / GitHub Secrets',
          scoreBrut: 9.4,
          gravite: 'Critique',
        },
      ],
    },
  },
};

export default function AdminClesApiPage() {
  const [cles, setCles] = useState([]);
  const [projets, setProjets] = useState([]);
  const [nom, setNom] = useState('');
  const [projetId, setProjetId] = useState('');
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [generatedKey, setGeneratedKey] = useState('');
  const [copied, setCopied] = useState(false);

  // CI/CD Simulator state
  const [simKey, setSimKey] = useState('');
  const [presetKey, setPresetKey] = useState('critique');
  const [simBody, setSimBody] = useState(() => JSON.stringify(SCAN_PRESETS.critique.payload, null, 2));
  const [simRunning, setSimRunning] = useState(false);
  const [simResponse, setSimResponse] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await adminApi.clesApi();
      setCles(res.cles || []);
      setProjets(res.projets || []);
      setProjetId((prev) => prev || (res.projets?.[0]?.id ? String(res.projets[0].id) : ''));
    } catch (err) {
      setError(err?.message || 'Erreur chargement clés API.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleCreate(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setGeneratedKey('');
    setCreating(true);
    try {
      const res = await adminApi.createCleApi({ nom, projetId: Number(projetId) });
      setGeneratedKey(res.cleEnClair || '');
      if (res.cleEnClair) setSimKey(res.cleEnClair);
      setSuccess(res.message || 'Clé générée.');
      setNom('');
      await load();
    } catch (err) {
      setError(err?.message || 'Création impossible.');
    } finally {
      setCreating(false);
    }
  }

  async function handleRevoke(cle) {
    if (!window.confirm(`Révoquer la clé "${cle.nom}" ? Les pipelines l’utilisant recevront 401.`)) return;
    setError('');
    setSuccess('');
    try {
      const res = await adminApi.revokeCleApi(cle.clePipelineId);
      setSuccess(res.message || 'Clé révoquée.');
      await load();
    } catch (err) {
      setError(err?.message || 'Révocation impossible.');
    }
  }

  async function copyKey() {
    await navigator.clipboard.writeText(generatedKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  function applyPreset(key) {
    setPresetKey(key);
    setSimBody(JSON.stringify(SCAN_PRESETS[key].payload, null, 2));
    setSimResponse(null);
  }

  async function runSimulator(e) {
    e.preventDefault();
    setSimResponse(null);

    let parsed;
    try {
      parsed = JSON.parse(simBody);
    } catch (err) {
      setSimResponse({
        ok: false,
        status: 0,
        ms: 0,
        body: `JSON invalide : ${err.message}`,
      });
      return;
    }

    setSimRunning(true);
    const t0 = performance.now();
    try {
      const res = await fetch('/api/Rapports', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${simKey.trim()}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(parsed),
      });
      const ms = Math.round(performance.now() - t0);
      const rawText = await res.text();
      let formatted = rawText;
      try {
        formatted = JSON.stringify(JSON.parse(rawText), null, 2);
      } catch {
        // Keep raw response text
      }
      setSimResponse({ ok: res.ok, status: res.status, ms, body: formatted || '(réponse vide)' });
      if (res.ok) {
        await load();
      }
    } catch (err) {
      setSimResponse({
        ok: false,
        status: 0,
        ms: Math.round(performance.now() - t0),
        body: err?.message || 'Erreur réseau.',
      });
    } finally {
      setSimRunning(false);
    }
  }

  return (
    <div className="spa-stack">
      {error && (
        <div className="spa-alert spa-alert-error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}
      {success && (
        <div className="spa-alert spa-alert-success">
          <CheckCircle2 size={16} />
          <span>{success}</span>
        </div>
      )}

      {generatedKey && (
        <div className="spa-secret-box">
          <div>
            <strong>Clé en clair (affichée une seule fois) :</strong>
            <code className="spa-mono">{generatedKey}</code>
          </div>
          <div className="spa-toolbar-group">
            <button type="button" className="spa-btn spa-btn-ghost spa-btn-sm" onClick={() => setSimKey(generatedKey)}>
              <Terminal size={13} />
              <span>Charger dans le simulateur</span>
            </button>
            <button type="button" className="spa-btn spa-btn-primary spa-btn-sm" onClick={copyKey}>
              {copied ? <Check size={14} /> : <Copy size={14} />}
              <span>{copied ? 'Copiée' : 'Copier'}</span>
            </button>
          </div>
        </div>
      )}

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2><Key size={16} /> Générer une clé pipeline CI/CD</h2>
        </div>
        <form onSubmit={handleCreate} className="spa-inline-form">
          <input
            className="spa-input"
            aria-label="Nom de la clé API"
            placeholder="Nom de la clé (ex: GitHub Actions Main)"
            value={nom}
            onChange={(e) => setNom(e.target.value)}
            required
          />
          <select
            className="spa-input"
            aria-label="Projet cible"
            value={projetId}
            onChange={(e) => setProjetId(e.target.value)}
            required
          >
            <option value="">-- Projet cible --</option>
            {projets.map((p) => (
              <option key={p.id} value={p.id}>{p.nom}</option>
            ))}
          </select>
          <button type="submit" className="spa-btn spa-btn-primary" disabled={creating || !projetId}>
            <Plus size={15} />
            <span>{creating ? 'Génération…' : 'Générer'}</span>
          </button>
        </form>
      </section>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2>Clés de pipeline ({cles.length})</h2>
        </div>
        <div className="spa-table-wrap">
          <table className="spa-table">
            <thead>
              <tr>
                <th>Nom</th>
                <th>Préfixe</th>
                <th>Projet</th>
                <th>Statut</th>
                <th>Création</th>
                <th>Dernière utilisation</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={7} className="spa-muted">Chargement…</td></tr>
              ) : cles.length === 0 ? (
                <tr><td colSpan={7} className="spa-muted">Aucune clé générée.</td></tr>
              ) : (
                cles.map((c) => (
                  <tr key={c.clePipelineId}>
                    <td><strong>{c.nom}</strong></td>
                    <td className="spa-mono">{c.prefixe}…</td>
                    <td>{c.projetNom}</td>
                    <td>
                      {c.estRevoquee ? (
                        <span className="spa-badge spa-badge-red">Révoquée</span>
                      ) : (
                        <span className="spa-badge spa-badge-green">Active</span>
                      )}
                    </td>
                    <td className="spa-mono">{formatDateTime(c.dateCreation)}</td>
                    <td className="spa-mono">{formatDateTime(c.derniereUtilisation)}</td>
                    <td>
                      {!c.estRevoquee && (
                        <button type="button" className="spa-btn spa-btn-danger spa-btn-sm" onClick={() => handleRevoke(c)}>
                          <Trash2 size={13} />
                          <span>Révoquer</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2><Terminal size={16} /> Simulateur d’ingestion CI/CD (POST /api/Rapports)</h2>
          <div className="p3-pill-row">
            {Object.entries(SCAN_PRESETS).map(([key, item]) => (
              <button
                key={key}
                type="button"
                className={`p3-chip-btn ${presetKey === key ? 'is-active' : ''}`}
                onClick={() => applyPreset(key)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={runSimulator} className="spa-form">
          <label className="spa-field">
            <span>Clé API Bearer (dso_live_…)</span>
            <input
              type="password"
              autoComplete="off"
              className="spa-input spa-mono"
              placeholder="Collez une clé dso_live_... générée ci-dessus"
              value={simKey}
              onChange={(e) => setSimKey(e.target.value)}
              required
            />
          </label>

          <label className="spa-field">
            <span>Payload JSON du rapport de sécurité</span>
            <textarea
              className="spa-input spa-mono p3-code-area"
              rows={11}
              value={simBody}
              onChange={(e) => setSimBody(e.target.value)}
              spellCheck={false}
              required
            />
          </label>

          <div>
            <button type="submit" className="spa-btn spa-btn-primary" disabled={simRunning || !simKey.trim()}>
              <Play size={14} />
              <span>{simRunning ? 'Envoi au pipeline…' : 'Exécuter le scan simulé'}</span>
            </button>
          </div>
        </form>

        {simResponse && (
          <div className={`p3-sim-output ${simResponse.ok ? 'is-ok' : 'is-err'}`}>
            <div className="p3-sim-output-head">
              <span className={`spa-badge ${simResponse.ok ? 'spa-badge-green' : 'spa-badge-red'} spa-mono`}>
                HTTP {simResponse.status || 'ERR'}
              </span>
              <span className="spa-muted spa-mono">{simResponse.ms} ms</span>
            </div>
            <pre className="p3-pre spa-mono">{simResponse.body}</pre>
          </div>
        )}
      </section>
    </div>
  );
}