import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Calculator,
  CheckCircle2,
  Globe,
  Lock,
  RefreshCw,
  Save,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import { adminApi } from '../../api/appApi';

const SEVERITIES = [
  { key: 'facteurFaible', label: 'Faible', defaultCvss: 3.1 },
  { key: 'facteurMoyenne', label: 'Moyenne', defaultCvss: 6.1 },
  { key: 'facteurHaute', label: 'Haute', defaultCvss: 7.5 },
  { key: 'facteurCritique', label: 'Critique', defaultCvss: 9.1 },
];

export default function AdminParametresPage() {
  const [form, setForm] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [recomputing, setRecomputing] = useState(false);
  const [testingTelegram, setTestingTelegram] = useState(false);
  const [telegramResult, setTelegramResult] = useState(null);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  // Sandbox state
  const [simCvss, setSimCvss] = useState(7.5);
  const [simSeverityKey, setSimSeverityKey] = useState('facteurHaute');
  const [simInternet, setSimInternet] = useState(true);

  useEffect(() => {
    let active = true;
    adminApi
      .parametres()
      .then((d) => {
        if (active) setForm({ ...d, telegramChatId: d.telegramChatId || '' });
      })
      .catch((err) => {
        if (active) setError(err?.message || 'Erreur chargement paramètres.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSave(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setSaving(true);
    try {
      const payload = {
        facteurFaible: Number(form.facteurFaible),
        facteurMoyenne: Number(form.facteurMoyenne),
        facteurHaute: Number(form.facteurHaute),
        facteurCritique: Number(form.facteurCritique),
        facteurInternet: Number(form.facteurInternet),
        facteurInterne: Number(form.facteurInterne),
        seuilAlerte: Number(form.seuilAlerte),
        telegramChatId: form.telegramChatId || null,
      };
      const res = await adminApi.saveParametres(payload);
      setSuccess(res.message || 'Paramètres enregistrés.');
    } catch (err) {
      setError(err?.message || 'Enregistrement impossible.');
    } finally {
      setSaving(false);
    }
  }

  async function handleRecalculer() {
    setError('');
    setSuccess('');
    setRecomputing(true);
    try {
      const res = await adminApi.recalculerScores();
      setSuccess(res.message || 'Scores recalculés.');
    } catch (err) {
      setError(err?.message || 'Recalcul impossible.');
    } finally {
      setRecomputing(false);
    }
  }

  async function handleTestTelegram() {
    setError('');
    setTelegramResult(null);
    setTestingTelegram(true);
    try {
      const response = await fetch('/api/admin/parametres/tester-telegram', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          telegramChatId: form.telegramChatId?.trim() || null,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        setTelegramResult({
          ok: false,
          message: data?.message || `Erreur HTTP ${response.status} lors du test Telegram.`,
        });
      } else {
        setTelegramResult({
          ok: Boolean(data.ok),
          message: data.message || (data.ok ? 'Message de test envoyé.' : 'Échec de l’envoi.'),
        });
      }
    } catch (err) {
      setTelegramResult({
        ok: false,
        message: err?.message || 'Erreur réseau lors du test Telegram.',
      });
    } finally {
      setTestingTelegram(false);
    }
  }

  const sandbox = useMemo(() => {
    if (!form) return null;
    const fSev = Number(form[simSeverityKey]) || 0;
    const fExp = Number(simInternet ? form.facteurInternet : form.facteurInterne) || 0;
    const seuil = Number(form.seuilAlerte) || 0;
    const score = Number((Number(simCvss) * fSev * fExp).toFixed(2));
    const triggered = score >= seuil;

    const matrix = SEVERITIES.map((sev) => {
      const factor = Number(form[sev.key]) || 0;
      const internalScore = Number((Number(simCvss) * factor * (Number(form.facteurInterne) || 0)).toFixed(2));
      const internetScore = Number((Number(simCvss) * factor * (Number(form.facteurInternet) || 0)).toFixed(2));
      return {
        ...sev,
        internalScore,
        internalBlocked: internalScore >= seuil,
        internetScore,
        internetBlocked: internetScore >= seuil,
      };
    });

    return { fSev, fExp, seuil, score, triggered, matrix };
  }, [form, simCvss, simSeverityKey, simInternet]);

  if (loading) return <p className="spa-muted">Chargement des paramètres…</p>;
  if (!form) {
    return (
      <div className="spa-alert spa-alert-error">
        <AlertTriangle size={16} />
        <span>{error}</span>
      </div>
    );
  }

  const numField = (key, label) => (
    <label className="spa-field" key={key}>
      <span>{label}</span>
      <input
        type="number"
        step="0.05"
        min="0.1"
        max="10"
        className="spa-input spa-mono"
        value={form[key]}
        onChange={(e) => setForm({ ...form, [key]: e.target.value })}
        required
      />
    </label>
  );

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
      {telegramResult && (
        <div className={`spa-alert ${telegramResult.ok ? 'spa-alert-success' : 'spa-alert-error'}`}>
          {telegramResult.ok ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
          <span>{telegramResult.message}</span>
        </div>
      )}

      <section className="spa-panel">
        <div className="spa-panel-head">
          <h2><Sliders size={16} /> Multiplicateurs de risque &amp; alertes Telegram</h2>
          <button type="button" className="spa-btn spa-btn-ghost" onClick={handleRecalculer} disabled={recomputing}>
            <RefreshCw size={14} />
            <span>{recomputing ? 'Recalcul…' : 'Recalculer les scores'}</span>
          </button>
        </div>

        <form onSubmit={handleSave} className="spa-form">
          <div className="spa-grid-3">
            {numField('facteurFaible', 'Facteur Faible')}
            {numField('facteurMoyenne', 'Facteur Moyenne')}
            {numField('facteurHaute', 'Facteur Haute')}
            {numField('facteurCritique', 'Facteur Critique')}
            {numField('facteurInternet', 'Facteur Internet')}
            {numField('facteurInterne', 'Facteur Interne')}
          </div>

          <div className="spa-grid-2">
            <label className="spa-field">
              <span>Seuil d’alerte SOC / Blocage CI (0 - 100)</span>
              <input
                type="number"
                step="0.25"
                min="0"
                max="100"
                className="spa-input spa-mono"
                value={form.seuilAlerte}
                onChange={(e) => setForm({ ...form, seuilAlerte: e.target.value })}
                required
              />
            </label>
            <label className="spa-field">
              <span>Telegram Chat ID (optionnel)</span>
              <input
                className="spa-input spa-mono"
                placeholder="-100..."
                value={form.telegramChatId}
                onChange={(e) => setForm({ ...form, telegramChatId: e.target.value })}
              />
            </label>
          </div>

          <div className="spa-toolbar-group">
            <button type="submit" className="spa-btn spa-btn-primary" disabled={saving}>
              <Save size={15} />
              <span>{saving ? 'Enregistrement…' : 'Enregistrer les paramètres'}</span>
            </button>

            <button
              type="button"
              className="spa-btn spa-btn-ghost"
              onClick={handleTestTelegram}
              disabled={testingTelegram}
            >
              <Send size={14} />
              <span>{testingTelegram ? 'Envoi du test…' : 'Tester la connexion Telegram'}</span>
            </button>
          </div>
        </form>
      </section>

      {sandbox && (
        <section className="spa-panel">
          <div className="spa-panel-head">
            <h2><Calculator size={16} /> Bac à sable de scoring (simulation en temps réel)</h2>
            <span className="spa-muted">Utilise les valeurs actuelles du formulaire ci-dessus</span>
          </div>

          <div className="p3-sandbox-grid">
            <div className="spa-form">
              <label className="spa-field">
                <span>
                  Score CVSS brut : <strong className="spa-mono">{Number(simCvss).toFixed(1)} / 10</strong>
                </span>
                <input
                  type="range"
                  min="0.1"
                  max="10"
                  step="0.1"
                  className="p3-range"
                  value={simCvss}
                  onChange={(e) => setSimCvss(Number(e.target.value))}
                />
              </label>

              <div className="spa-field">
                <span>Gravité de la vulnérabilité</span>
                <div className="p3-pill-row">
                  {SEVERITIES.map((sev) => (
                    <button
                      key={sev.key}
                      type="button"
                      className={`p3-chip-btn ${simSeverityKey === sev.key ? 'is-active' : ''}`}
                      onClick={() => setSimSeverityKey(sev.key)}
                    >
                      {sev.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="spa-field">
                <span>Surface d’exposition du projet</span>
                <div className="p3-pill-row">
                  <button
                    type="button"
                    className={`p3-chip-btn ${simInternet ? 'is-active' : ''}`}
                    onClick={() => setSimInternet(true)}
                  >
                    <Globe size={13} /> Exposé Internet (×{Number(form.facteurInternet || 0).toFixed(2)})
                  </button>
                  <button
                    type="button"
                    className={`p3-chip-btn ${!simInternet ? 'is-active' : ''}`}
                    onClick={() => setSimInternet(false)}
                  >
                    <Lock size={13} /> Interne (×{Number(form.facteurInterne || 0).toFixed(2)})
                  </button>
                </div>
              </div>
            </div>

            <div className={`p3-verdict-card ${sandbox.triggered ? 'is-blocked' : 'is-allowed'}`}>
              <div className="p3-verdict-top">
                <span className="spa-muted">Score pondéré simulé</span>
                <span className={`spa-badge ${sandbox.triggered ? 'spa-badge-red' : 'spa-badge-green'}`}>
                  {sandbox.triggered ? (
                    <><ShieldAlert size={12} /> Alerte SOC + Blocage CI</>
                  ) : (
                    <><ShieldCheck size={12} /> Pipeline autorisé</>
                  )}
                </span>
              </div>

              <div className="p3-verdict-score spa-mono">{sandbox.score.toFixed(2)}</div>
              <div className="p3-formula spa-mono">
                {Number(simCvss).toFixed(1)} × {sandbox.fSev.toFixed(2)} × {sandbox.fExp.toFixed(2)} = {sandbox.score.toFixed(2)}
                {' · '}Seuil : {sandbox.seuil.toFixed(2)}
              </div>

              <div className="spa-bar" style={{ marginTop: 12 }}>
                <div
                  className={`spa-bar-fill ${sandbox.triggered ? 'spa-fill-danger' : 'spa-fill-good'}`}
                  style={{
                    width: `${Math.min(100, sandbox.seuil > 0 ? (sandbox.score / (sandbox.seuil * 1.5)) * 100 : 100)}%`,
                  }}
                />
              </div>
            </div>
          </div>

          <div className="spa-table-wrap" style={{ marginTop: 16 }}>
            <table className="spa-table">
              <thead>
                <tr>
                  <th>Gravité (pour CVSS {Number(simCvss).toFixed(1)})</th>
                  <th>Projet Interne</th>
                  <th>Projet Exposé Internet</th>
                </tr>
              </thead>
              <tbody>
                {sandbox.matrix.map((row) => (
                  <tr key={row.key}>
                    <td><strong>{row.label}</strong></td>
                    <td>
                      <span className={`spa-badge ${row.internalBlocked ? 'spa-badge-red' : 'spa-badge-green'} spa-mono`}>
                        {row.internalScore.toFixed(2)} · {row.internalBlocked ? 'Bloqué' : 'Autorisé'}
                      </span>
                    </td>
                    <td>
                      <span className={`spa-badge ${row.internetBlocked ? 'spa-badge-red' : 'spa-badge-green'} spa-mono`}>
                        {row.internetScore.toFixed(2)} · {row.internetBlocked ? 'Bloqué' : 'Autorisé'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}