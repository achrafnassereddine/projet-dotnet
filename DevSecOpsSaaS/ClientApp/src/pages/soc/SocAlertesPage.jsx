import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Bell,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  Filter,
  Globe,
  History,
  Lock,
  Package,
  Printer,
  RefreshCw,
  Search,
  ShieldCheck,
  UserCheck,
  X,
} from 'lucide-react';
import { downloadCsv, formatDateFr, formatScore, getSlaInfo, socApi } from '../../api/devSoc';
import { CopyButton } from '../../components/ui/CopyButton';
import { EmptyState } from '../../components/ui/EmptyState';
import { Pagination } from '../../components/ui/Pagination';
import { CardListSkeleton } from '../../components/ui/Skeleton';
import { useToast } from '../../components/ui/ToastContext';
import { useFocusTrap } from '../../components/ui/useFocusTrap';

function graviteClass(code) {
  const s = String(code || '').toLowerCase();
  if (s.startsWith('crit')) return 'ds-badge-danger';
  if (s.startsWith('haut')) return 'ds-badge-high';
  if (s.startsWith('moy')) return 'ds-badge-warn';
  return 'ds-badge-neutral';
}

function statutAlerteClass(code) {
  if (code === 'Resolue') return 'ds-badge-ok';
  if (code === 'FauxPositif') return 'ds-badge-neutral';
  if (code === 'EnCours') return 'ds-badge-warn';
  return 'ds-badge-danger';
}

export default function SocAlertesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const statutAlerteIdParam = searchParams.get('statutAlerteId') || '';
  const statutCodeParam = searchParams.get('statutCode') || '';

  const [payload, setPayload] = useState({
    statutAlerteIdFiltre: null,
    statutsDisponibles: [],
    alertes: [],
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('score');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const [selectedIds, setSelectedIds] = useState(() => new Set());
  const [openTimelineId, setOpenTimelineId] = useState(null);
  const [bulkBusy, setBulkBusy] = useState(false);

  // Modal: { type: 'take' | 'close', alerte, statutCibleId, commentaire }
  const [modal, setModal] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const toast = useToast();
  const modalTrapRef = useFocusTrap(Boolean(modal), () => {
    if (!submitting) setModal(null);
  });

  const closureStatuses = useMemo(
    () =>
      payload.statutsDisponibles.filter(
        (s) => s.code === 'Resolue' || s.code === 'FauxPositif'
      ),
    [payload.statutsDisponibles]
  );

  const load = useCallback(
    async (signal) => {
      setLoading(true);
      setError('');
      try {
        const res = await socApi.alertes(
          {
            statutAlerteId: statutAlerteIdParam || undefined,
            statutCode: !statutAlerteIdParam && statutCodeParam ? statutCodeParam : undefined,
          },
          signal
        );
        setPayload(res);
        setSelectedIds(new Set());
      } catch (err) {
        if (err?.name !== 'AbortError') {
          setError(err?.message || 'Erreur lors du chargement des alertes.');
        }
      } finally {
        setLoading(false);
      }
    },
    [statutAlerteIdParam, statutCodeParam]
  );

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? payload.alertes.filter((a) =>
          [a.cveId, a.titreVulnerabilite, a.projetNom, a.package, a.analysteAssigneNom, a.commentaire]
            .some((f) => String(f || '').toLowerCase().includes(q))
        )
      : payload.alertes;

    return [...list].sort((a, b) => {
      if (sortBy === 'score') return Number(b.scoreReel) - Number(a.scoreReel);
      if (sortBy === 'oldest') return new Date(a.dateCreation) - new Date(b.dateCreation);
      return new Date(b.dateCreation) - new Date(a.dateCreation);
    });
  }, [payload.alertes, search, sortBy]);

  useEffect(() => {
    setPage(1);
  }, [search, sortBy, statutAlerteIdParam, statutCodeParam, pageSize]);

  const paged = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, page, pageSize]);

  const openOnPage = useMemo(
    () => paged.filter((a) => a.statutCode !== 'Resolue' && a.statutCode !== 'FauxPositif'),
    [paged]
  );

  function toggleSelect(id) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAllPage() {
    if (openOnPage.length === 0) return;
    const allSelected = openOnPage.every((a) => selectedIds.has(a.alerteId));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const a of openOnPage) {
        if (allSelected) next.delete(a.alerteId);
        else next.add(a.alerteId);
      }
      return next;
    });
  }

  function updateStatutFilter(val) {
    const next = new URLSearchParams(searchParams);
    next.delete('statutCode');
    if (val) next.set('statutAlerteId', val);
    else next.delete('statutAlerteId');
    setSearchParams(next);
  }

  function resetAll() {
    setSearch('');
    setSearchParams({});
  }

  function openTakeModal(alerte) {
    setError('');
    setModal({
      type: 'take',
      alerte,
      commentaire: alerte.commentaire || '',
    });
  }

  function openCloseModal(alerte) {
    setError('');
    setModal({
      type: 'close',
      alerte,
      statutCibleId: closureStatuses[0]?.value ?? '',
      commentaire: alerte.commentaire || '',
    });
  }

  async function handleModalSubmit(e) {
    e.preventDefault();
    if (!modal) return;
    setSubmitting(true);
    setError('');
    try {
      const res =
        modal.type === 'take'
          ? await socApi.prendreEnCharge(modal.alerte.alerteId, modal.commentaire)
          : await socApi.cloturer(modal.alerte.alerteId, modal.statutCibleId, modal.commentaire);
      toast.success(res?.message || 'Alerte mise à jour.');
      setModal(null);
      await load();
    } catch (err) {
      const msg = err?.message || 'Échec de la mise à jour de l’alerte.';
      setError(msg);
      toast.error(msg);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleBulk(action) {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    setBulkBusy(true);
    setError('');
    try {
      const res = await socApi.bulkAction(ids, action, null);
      toast.success(res?.message || `${ids.length} alerte(s) traitée(s).`);
      await load();
    } catch (err) {
      const msg = err?.message || 'Échec du traitement groupé.';
      setError(msg);
      toast.error(msg);
    } finally {
      setBulkBusy(false);
    }
  }

  function exportCsv() {
    downloadCsv(
      'soc-alertes.csv',
      ['ID', 'CVE', 'Gravité', 'Statut', 'Score Réel', 'CVSS Brut', 'Projet', 'Exposition', 'Package', 'Analyste', 'Créée', 'Clôturée', 'Commentaire'],
      filtered.map((a) => [
        a.alerteId,
        a.cveId,
        a.graviteCode,
        a.statutLibelle,
        formatScore(a.scoreReel),
        formatScore(a.scoreBrut),
        a.projetNom,
        a.projetExposeInternet ? 'Internet' : 'Interne',
        a.package,
        a.analysteAssigneNom || '',
        formatDateFr(a.dateCreation),
        formatDateFr(a.dateCloture),
        a.commentaire || '',
      ])
    );
    toast.success(`${filtered.length} alerte(s) exportée(s) en CSV.`);
  }

  const selectedStatutValue =
    statutAlerteIdParam ||
    (payload.statutAlerteIdFiltre ? String(payload.statutAlerteIdFiltre) : '');
  const hasFilters = Boolean(statutAlerteIdParam || statutCodeParam || search);
  const allOpenSelected = openOnPage.length > 0 && openOnPage.every((a) => selectedIds.has(a.alerteId));

  return (
    <div className="ds-page">
      <div className="ds-header-row">
        <div>
          <h2 className="ds-section-title">Alertes SOC ({filtered.length})</h2>
          <p className="spa-muted">Triage, SLA, traitement groupé et chronologie d’audit intégrée.</p>
        </div>
        <div className="ds-actions-row ui-no-print">
          <button
            type="button"
            className="spa-btn spa-btn-ghost ds-btn-sm"
            onClick={exportCsv}
            disabled={filtered.length === 0}
          >
            <Download size={14} aria-hidden="true" />
            <span>CSV</span>
          </button>
          <button
            type="button"
            className="spa-btn spa-btn-ghost ds-btn-sm"
            onClick={() => window.print()}
            disabled={filtered.length === 0}
          >
            <Printer size={14} aria-hidden="true" />
            <span>Rapport PDF</span>
          </button>
          <button
            type="button"
            className="spa-btn spa-btn-ghost ds-btn-sm"
            onClick={() => load()}
            disabled={loading}
          >
            <RefreshCw size={14} className={loading ? 'ds-spin' : ''} aria-hidden="true" />
            <span>Actualiser</span>
          </button>
        </div>
      </div>

      <div className="ds-filter-bar ui-no-print">
        <div className="ds-filter-label">
          <Filter size={14} aria-hidden="true" />
          <span>Statut</span>
        </div>

        <div className="ui-search-wrap">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            className="spa-input ui-search-input"
            placeholder="CVE, projet, analyste, commentaire..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Rechercher une alerte"
          />
        </div>

        <select
          className="spa-input ds-select"
          value={selectedStatutValue}
          onChange={(e) => updateStatutFilter(e.target.value)}
          aria-label="Filtrer par statut"
        >
          <option value="">Tous les statuts</option>
          {payload.statutsDisponibles.map((s) => (
            <option key={s.value} value={String(s.value)}>
              {s.text}
            </option>
          ))}
        </select>

        <select
          className="spa-input ds-select"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
          aria-label="Trier les alertes"
        >
          <option value="score">Tri : Score réel</option>
          <option value="newest">Tri : Plus récentes</option>
          <option value="oldest">Tri : Plus anciennes (SLA)</option>
        </select>

        {openOnPage.length > 0 && (
          <label className="ui-check-label">
            <input
              type="checkbox"
              checked={allOpenSelected}
              onChange={toggleSelectAllPage}
            />
            <span>Tout sélectionner</span>
          </label>
        )}

        {hasFilters && (
          <button type="button" className="spa-btn spa-btn-ghost ds-btn-sm" onClick={resetAll}>
            Réinitialiser
          </button>
        )}
      </div>

      {selectedIds.size > 0 && (
        <div className="ui-bulk-bar ui-no-print" role="region" aria-label="Actions groupées">
          <span>
            <strong>{selectedIds.size}</strong> alerte(s) sélectionnée(s)
          </span>
          <div className="ds-actions-row">
            <button
              type="button"
              className="spa-btn spa-btn-ghost ds-btn-sm"
              disabled={bulkBusy}
              onClick={() => handleBulk('PrendreEnCharge')}
            >
              <UserCheck size={13} aria-hidden="true" />
              <span>Prendre en charge</span>
            </button>
            <button
              type="button"
              className="spa-btn spa-btn-primary ds-btn-sm"
              disabled={bulkBusy}
              onClick={() => handleBulk('Resolue')}
            >
              <ShieldCheck size={13} aria-hidden="true" />
              <span>Marquer Résolues</span>
            </button>
            <button
              type="button"
              className="spa-btn spa-btn-ghost ds-btn-sm"
              disabled={bulkBusy}
              onClick={() => handleBulk('FauxPositif')}
            >
              <span>Faux positifs</span>
            </button>
            <button
              type="button"
              className="ds-icon-btn"
              onClick={() => setSelectedIds(new Set())}
              aria-label="Effacer la sélection"
            >
              <X size={15} />
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="spa-alert spa-alert-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading && payload.alertes.length === 0 ? (
        <CardListSkeleton count={3} />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="Aucune alerte affichée"
          description="Aucune alerte SOC ne correspond aux filtres actifs."
          actionLabel={hasFilters ? 'Réinitialiser les filtres' : undefined}
          onAction={hasFilters ? resetAll : undefined}
        />
      ) : (
        <>
          <div className="ds-alert-cards">
            {paged.map((a) => {
              const isClosed = a.statutCode === 'Resolue' || a.statutCode === 'FauxPositif';
              const sla = getSlaInfo(a.dateCreation, isClosed);
              const isSelected = selectedIds.has(a.alerteId);
              const hist = Array.isArray(a.historique) ? a.historique : [];
              const timelineOpen = openTimelineId === a.alerteId;

              return (
                <div
                  key={a.alerteId}
                  className={`ds-alert-card ${isSelected ? 'ui-card-selected' : ''}`}
                >
                  <div className="ds-alert-card-head">
                    <div className="ds-alert-badges">
                      {!isClosed && (
                        <input
                          type="checkbox"
                          className="ui-card-check ui-no-print"
                          checked={isSelected}
                          onChange={() => toggleSelect(a.alerteId)}
                          aria-label={`Sélectionner l'alerte #${a.alerteId}`}
                        />
                      )}
                      <span className="ds-mono-id">#{a.alerteId}</span>
                      <span className="ui-inline-copy">
                        <span className="ds-mono-id">{a.cveId}</span>
                        <CopyButton value={a.cveId} label={`Copier ${a.cveId}`} />
                      </span>
                      <span className={`ds-badge ${graviteClass(a.graviteCode)}`}>
                        {a.graviteCode}
                      </span>
                      <span className={`ds-badge ${statutAlerteClass(a.statutCode)}`}>
                        {a.statutLibelle}
                      </span>
                      {!isClosed && (
                        <span className={`ds-badge ds-badge-${sla.tone}`}>
                          <Clock size={11} aria-hidden="true" />
                          <span>{sla.label}</span>
                        </span>
                      )}
                      <span className={`ds-badge ${a.projetExposeInternet ? 'ds-badge-danger' : 'ds-badge-neutral'}`}>
                        {a.projetExposeInternet ? <Globe size={11} aria-hidden="true" /> : <Lock size={11} aria-hidden="true" />}
                        <span>{a.projetExposeInternet ? 'Internet' : 'Interne'}</span>
                      </span>
                      <span className={`ds-badge ${a.notificationEnvoyee ? 'ds-badge-ok' : 'ds-badge-neutral'}`}>
                        <Bell size={11} aria-hidden="true" />
                        <span>{a.notificationEnvoyee ? 'Telegram envoyé' : 'Non notifié'}</span>
                      </span>
                    </div>

                    <div className="ds-score-pill">
                      <span>Score réel</span>
                      <strong>{formatScore(a.scoreReel)}</strong>
                      <small>CVSS {formatScore(a.scoreBrut)}</small>
                    </div>
                  </div>

                  <div className="ds-alert-body">
                    <h3>{a.titreVulnerabilite}</h3>
                    <div className="ds-alert-meta">
                      <span><strong>Projet :</strong> {a.projetNom}</span>
                      <span className="ds-inline-meta">
                        <Package size={12} aria-hidden="true" /> {a.package}
                      </span>
                      <span><strong>Créée :</strong> {formatDateFr(a.dateCreation)}</span>
                      {a.datePriseEnCharge && (
                        <span><strong>Prise en charge :</strong> {formatDateFr(a.datePriseEnCharge)}</span>
                      )}
                      {a.dateCloture && (
                        <span><strong>Clôturée :</strong> {formatDateFr(a.dateCloture)}</span>
                      )}
                      {a.analysteAssigneNom && (
                        <span><strong>Analyste :</strong> {a.analysteAssigneNom}</span>
                      )}
                    </div>
                    {a.commentaire && (
                      <div className="ds-comment-box">
                        <strong>Commentaire :</strong> {a.commentaire}
                      </div>
                    )}
                  </div>

                  <div className="ds-alert-actions ui-no-print">
                    <button
                      type="button"
                      className="spa-btn spa-btn-ghost ds-btn-sm ui-timeline-toggle"
                      aria-expanded={timelineOpen}
                      aria-controls={`soc-timeline-${a.alerteId}`}
                      onClick={() => setOpenTimelineId(timelineOpen ? null : a.alerteId)}
                    >
                      <History size={13} aria-hidden="true" />
                      <span>Journal ({hist.length})</span>
                      {timelineOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                    </button>

                    <div className="ds-actions-row">
                      {!isClosed && (
                        <>
                          <button
                            type="button"
                            className="spa-btn spa-btn-ghost ds-btn-sm"
                            onClick={() => openTakeModal(a)}
                          >
                            <UserCheck size={14} aria-hidden="true" />
                            <span>{a.statutCode === 'EnCours' ? 'Mettre à jour la note' : 'Prendre en charge'}</span>
                          </button>
                          <button
                            type="button"
                            className="spa-btn spa-btn-primary ds-btn-sm"
                            onClick={() => openCloseModal(a)}
                            disabled={closureStatuses.length === 0}
                          >
                            <ShieldCheck size={14} aria-hidden="true" />
                            <span>Clôturer</span>
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {timelineOpen && (
                    <div id={`soc-timeline-${a.alerteId}`} className="ui-timeline-panel">
                      {hist.length === 0 ? (
                        <p className="spa-muted">Aucun événement d’audit associé à cette vulnérabilité.</p>
                      ) : (
                        <ol className="ui-timeline-list">
                          {hist.map((h) => (
                            <li key={h.journalAuditId} className="ui-timeline-item">
                              <span className="ui-timeline-dot" aria-hidden="true" />
                              <div className="ui-timeline-body">
                                <div className="ds-audit-top">
                                  <strong>{h.action}</strong>
                                  <span>{formatDateFr(h.dateAction)}</span>
                                </div>
                                <div className="ds-cell-sub">{h.acteurNom} · {h.categorie}</div>
                                {h.details && <div className="ds-audit-details">{h.details}</div>}
                              </div>
                            </li>
                          ))}
                        </ol>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <Pagination
            page={page}
            pageSize={pageSize}
            total={filtered.length}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
          />
        </>
      )}

      {modal && (
        <div
          className="ds-modal-backdrop ui-no-print"
          role="dialog"
          aria-modal="true"
          aria-labelledby="soc-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !submitting) setModal(null);
          }}
        >
          <div className="ds-modal" ref={modalTrapRef}>
            <div className="ds-modal-head">
              <h3 id="soc-modal-title">
                {modal.type === 'take'
                  ? `Prendre en charge l’alerte #${modal.alerte.alerteId}`
                  : `Clôturer l’alerte #${modal.alerte.alerteId}`}
              </h3>
              <button
                type="button"
                className="ds-icon-btn"
                onClick={() => setModal(null)}
                disabled={submitting}
                aria-label="Fermer la fenêtre"
              >
                <X size={17} />
              </button>
            </div>

            <div className="ds-cell-sub">
              {modal.alerte.projetNom} · {modal.alerte.cveId} — {modal.alerte.titreVulnerabilite}
            </div>

            <form onSubmit={handleModalSubmit} className="spa-form">
              {modal.type === 'close' && (
                <label className="spa-field">
                  <span>Disposition de clôture</span>
                  <select
                    className="spa-input"
                    value={modal.statutCibleId}
                    onChange={(e) => setModal({ ...modal, statutCibleId: e.target.value })}
                    required
                  >
                    {closureStatuses.map((s) => (
                      <option key={s.value} value={s.value}>
                        {s.text}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              <label className="spa-field">
                <span>Commentaire d’investigation / justification (max 2 000 caractères)</span>
                <textarea
                  className="spa-input ds-textarea"
                  maxLength={2000}
                  rows={4}
                  value={modal.commentaire}
                  onChange={(e) => setModal({ ...modal, commentaire: e.target.value })}
                  placeholder={
                    modal.type === 'take'
                      ? 'Ex : Vérification en cours sur la branche release...'
                      : 'Ex : Correctif déployé en production ou faux positif confirmé...'
                  }
                />
              </label>

              <div className="ds-modal-actions">
                <button
                  type="button"
                  className="spa-btn spa-btn-ghost"
                  onClick={() => setModal(null)}
                  disabled={submitting}
                >
                  Annuler
                </button>
                <button type="submit" className="spa-btn spa-btn-primary" disabled={submitting}>
                  {submitting
                    ? 'Enregistrement...'
                    : modal.type === 'take'
                      ? 'Confirmer la prise en charge'
                      : 'Confirmer la clôture'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}