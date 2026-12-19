import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Bug,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  FileCode,
  Filter,
  GitBranch,
  History,
  Package,
  Play,
  Printer,
  RefreshCw,
  Search,
} from 'lucide-react';
import { devApi, downloadCsv, formatDateFr, formatScore, safeHttpUrl } from '../../api/devSoc';
import { CopyButton } from '../../components/ui/CopyButton';
import { EmptyState } from '../../components/ui/EmptyState';
import { Pagination } from '../../components/ui/Pagination';
import { TableSkeleton } from '../../components/ui/Skeleton';
import { useToast } from '../../components/ui/ToastContext';

function graviteClass(code) {
  const s = String(code || '').toLowerCase();
  if (s.startsWith('crit')) return 'ds-badge-danger';
  if (s.startsWith('haut')) return 'ds-badge-high';
  if (s.startsWith('moy')) return 'ds-badge-warn';
  return 'ds-badge-neutral';
}

function statutVulnClass(code) {
  if (code === 'Corrigee') return 'ds-badge-ok';
  if (code === 'EnCoursCorrection') return 'ds-badge-warn';
  return 'ds-badge-danger';
}

export default function DevVulnerabilitesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const projetIdParam = searchParams.get('projetId') || '';
  const statutIdParam = searchParams.get('statutId') || '';
  const statutCodeParam = searchParams.get('statutCode') || '';

  const [payload, setPayload] = useState({
    projetsAffectes: [],
    statutsDisponibles: [],
    vulnerabilites: [],
    statutIdFiltre: null,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState(null);
  const [expandedId, setExpandedId] = useState(null);

  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('scoreReel');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const toast = useToast();

  const load = useCallback(
    async (signal) => {
      setLoading(true);
      setError('');
      try {
        const res = await devApi.vulnerabilites(
          {
            projetId: projetIdParam || undefined,
            statutId: statutIdParam || undefined,
            statutCode: !statutIdParam && statutCodeParam ? statutCodeParam : undefined,
          },
          signal
        );
        setPayload(res);
      } catch (err) {
        if (err?.name !== 'AbortError') {
          setError(err?.message || 'Erreur lors du chargement des vulnérabilités.');
        }
      } finally {
        setLoading(false);
      }
    },
    [projetIdParam, statutIdParam, statutCodeParam]
  );

  useEffect(() => {
    const ac = new AbortController();
    load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? payload.vulnerabilites.filter((v) =>
          [v.cveId, v.titre, v.package, v.projetNom, v.fichier, v.outilDetection]
            .some((field) => String(field || '').toLowerCase().includes(q))
        )
      : payload.vulnerabilites;

    return [...list].sort((a, b) => {
      if (sortBy === 'scoreReel') return Number(b.scoreReel) - Number(a.scoreReel);
      if (sortBy === 'scoreBrut') return Number(b.scoreBrut) - Number(a.scoreBrut);
      if (sortBy === 'date') return new Date(b.datePremiereDetection) - new Date(a.datePremiereDetection);
      return String(a.projetNom || '').localeCompare(String(b.projetNom || ''), 'fr');
    });
  }, [payload.vulnerabilites, search, sortBy]);

  useEffect(() => {
    setPage(1);
  }, [search, sortBy, projetIdParam, statutIdParam, statutCodeParam, pageSize]);

  const paged = useMemo(() => {
    const start = (page - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, page, pageSize]);

  function updateFilter(key, val) {
    const next = new URLSearchParams(searchParams);
    if (key === 'statutId') next.delete('statutCode');
    if (val) next.set(key, val);
    else next.delete(key);
    setSearchParams(next);
  }

  function resetAll() {
    setSearch('');
    setSearchParams({});
  }

  async function handlePasserEnCours(vuln) {
    setBusyId(vuln.vulnerabiliteId);
    setError('');
    try {
      const res = await devApi.passerEnCours(vuln.vulnerabiliteId);
      toast.success(res?.message || `Vulnérabilité ${vuln.cveId} passée en cours.`);
      await load();
    } catch (err) {
      const msg = err?.message || 'Impossible de modifier le statut.';
      setError(msg);
      toast.error(msg);
    } finally {
      setBusyId(null);
    }
  }

  function exportCsv() {
    downloadCsv(
      'dev-vulnerabilites.csv',
      ['CVE', 'Titre', 'Projet', 'Package', 'Gravité', 'Score Réel', 'CVSS Brut', 'Statut', 'Fichier', 'Ligne', 'Détection'],
      filtered.map((v) => [
        v.cveId,
        v.titre,
        v.projetNom,
        v.package,
        v.graviteLibelle,
        formatScore(v.scoreReel),
        formatScore(v.scoreBrut),
        v.statutLibelle,
        v.fichier || '',
        v.ligne || '',
        formatDateFr(v.datePremiereDetection),
      ])
    );
    toast.success(`${filtered.length} vulnérabilité(s) exportée(s) en CSV.`);
  }

  const selectedStatutValue =
    statutIdParam || (payload.statutIdFiltre ? String(payload.statutIdFiltre) : '');
  const hasFilters = Boolean(projetIdParam || statutIdParam || statutCodeParam || search);

  return (
    <div className="ds-page">
      <div className="ds-header-row">
        <div>
          <h2 className="ds-section-title">Vulnérabilités ({filtered.length})</h2>
          <p className="spa-muted">Classées par risque réel avec historique d’audit et export rapport.</p>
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
          <span>Filtres</span>
        </div>

        <div className="ui-search-wrap">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            className="spa-input ui-search-input"
            placeholder="CVE, package, titre, fichier..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Rechercher une vulnérabilité"
          />
        </div>

        <select
          className="spa-input ds-select"
          value={projetIdParam}
          onChange={(e) => updateFilter('projetId', e.target.value)}
          aria-label="Filtrer par projet"
        >
          <option value="">Tous les projets</option>
          {payload.projetsAffectes.map((p) => (
            <option key={p.value} value={String(p.value)}>
              {p.text}
            </option>
          ))}
        </select>

        <select
          className="spa-input ds-select"
          value={selectedStatutValue}
          onChange={(e) => updateFilter('statutId', e.target.value)}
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
          aria-label="Trier les vulnérabilités"
        >
          <option value="scoreReel">Tri : Score réel</option>
          <option value="scoreBrut">Tri : CVSS brut</option>
          <option value="date">Tri : Plus récentes</option>
          <option value="projet">Tri : Projet (A–Z)</option>
        </select>

        {hasFilters && (
          <button type="button" className="spa-btn spa-btn-ghost ds-btn-sm" onClick={resetAll}>
            Réinitialiser
          </button>
        )}
      </div>

      {error && (
        <div className="spa-alert spa-alert-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading && payload.vulnerabilites.length === 0 ? (
        <TableSkeleton rows={6} cols={7} />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={Bug}
          title="Aucune vulnérabilité affichée"
          description="Aucune vulnérabilité ne correspond aux filtres ou à la recherche en cours."
          actionLabel={hasFilters ? 'Réinitialiser les filtres' : undefined}
          onAction={hasFilters ? resetAll : undefined}
        />
      ) : (
        <>
          <div className="ds-table-wrap">
            <table className="ds-table">
              <thead>
                <tr>
                  <th className="ds-col-expand ui-no-print" />
                  <th>CVE / Titre</th>
                  <th>Projet / Package</th>
                  <th>Gravité</th>
                  <th>Scores</th>
                  <th>Statut</th>
                  <th>Détection</th>
                  <th className="ds-col-right ui-no-print">Action</th>
                </tr>
              </thead>
              <tbody>
                {paged.map((v) => {
                  const isOpen = expandedId === v.vulnerabiliteId;
                  const depotHref = safeHttpUrl(v.depotUrl);
                  const locString = v.fichier ? `${v.fichier}${v.ligne ? `:${v.ligne}` : ''}` : '';
                  return (
                    <Fragment key={v.vulnerabiliteId}>
                      <tr className={isOpen ? 'ds-row-expanded' : ''}>
                        <td className="ds-col-expand ui-no-print">
                          <button
                            type="button"
                            className="ds-icon-btn"
                            onClick={() => setExpandedId(isOpen ? null : v.vulnerabiliteId)}
                            aria-expanded={isOpen}
                            aria-controls={`vuln-detail-${v.vulnerabiliteId}`}
                            aria-label={`${isOpen ? 'Masquer' : 'Afficher'} les détails de ${v.cveId}`}
                          >
                            {isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                          </button>
                        </td>
                        <td>
                          <div className="ui-inline-copy">
                            <span className="ds-mono-id">{v.cveId}</span>
                            <CopyButton value={v.cveId} label={`Copier ${v.cveId}`} />
                          </div>
                          <div className="ds-cell-sub ds-clamp">{v.titre}</div>
                        </td>
                        <td>
                          <div className="ds-cell-title">
                            <strong>{v.projetNom}</strong>
                          </div>
                          <div className="ds-cell-sub ds-inline-meta">
                            <Package size={11} aria-hidden="true" />
                            <span>{v.package}</span>
                          </div>
                        </td>
                        <td>
                          <span className={`ds-badge ${graviteClass(v.graviteCode)}`}>
                            {v.graviteLibelle}
                          </span>
                        </td>
                        <td className="ds-nowrap">
                          <div className="ds-score-main">{formatScore(v.scoreReel)}</div>
                          <div className="ds-cell-sub">CVSS {formatScore(v.scoreBrut)}</div>
                        </td>
                        <td>
                          <span className={`ds-badge ${statutVulnClass(v.statutCode)}`}>
                            {v.statutLibelle}
                          </span>
                        </td>
                        <td className="ds-nowrap">
                          <div>{formatDateFr(v.datePremiereDetection)}</div>
                          {v.outilDetection && <div className="ds-cell-sub">{v.outilDetection}</div>}
                        </td>
                        <td className="ds-col-right ds-nowrap ui-no-print">
                          {v.statutCode === 'Ouverte' ? (
                            <button
                              type="button"
                              className="spa-btn spa-btn-primary ds-btn-sm"
                              disabled={busyId === v.vulnerabiliteId}
                              onClick={() => handlePasserEnCours(v)}
                            >
                              <Play size={12} aria-hidden="true" />
                              <span>{busyId === v.vulnerabiliteId ? '...' : 'Passer en cours'}</span>
                            </button>
                          ) : (
                            <span className="ds-cell-sub">—</span>
                          )}
                        </td>
                      </tr>

                      {isOpen && (
                        <tr id={`vuln-detail-${v.vulnerabiliteId}`} className="ds-detail-row">
                          <td colSpan={8}>
                            <div className="ds-detail-grid">
                              <div className="ds-detail-block">
                                <h4>Détails techniques</h4>
                                <div className="ds-meta-list">
                                  <div>
                                    <span><FileCode size={12} aria-hidden="true" /> Localisation</span>
                                    <div className="ui-inline-copy">
                                      <code>{locString || '—'}</code>
                                      {locString && <CopyButton value={locString} label="Copier la localisation" />}
                                    </div>
                                  </div>
                                  <div>
                                    <span><GitBranch size={12} aria-hidden="true" /> Branche / Commit</span>
                                    <code>
                                      {v.brancheDetection || '—'}
                                      {v.commitShaDetection ? ` · ${v.commitShaDetection.slice(0, 10)}` : ''}
                                    </code>
                                  </div>
                                  {depotHref && (
                                    <div>
                                      <span>Dépôt</span>
                                      <div className="ui-inline-copy">
                                        <a href={depotHref} target="_blank" rel="noreferrer" className="ds-sub-link">
                                          <span>{depotHref}</span>
                                          <ExternalLink size={11} aria-hidden="true" />
                                        </a>
                                        <CopyButton value={depotHref} label="Copier l'URL du dépôt" />
                                      </div>
                                    </div>
                                  )}
                                </div>

                                <h4 className="ds-mt">Recommandation</h4>
                                <p className="ds-rec-text">
                                  {v.recommandation || 'Aucune recommandation fournie par le scanner.'}
                                </p>
                              </div>

                              <div className="ds-detail-block">
                                <h4><History size={13} aria-hidden="true" /> Historique d’audit ({v.historique?.length || 0})</h4>
                                {!v.historique || v.historique.length === 0 ? (
                                  <p className="spa-muted">Aucun événement d’audit enregistré pour cette vulnérabilité.</p>
                                ) : (
                                  <div className="ds-audit-list">
                                    {v.historique.map((h) => (
                                      <div key={h.journalAuditId} className="ds-audit-item">
                                        <div className="ds-audit-top">
                                          <strong>{h.action}</strong>
                                          <span>{formatDateFr(h.dateAction)}</span>
                                        </div>
                                        <div className="ds-cell-sub">
                                          {h.acteurNom} · {h.categorie}
                                        </div>
                                        {h.details && <div className="ds-audit-details">{h.details}</div>}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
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
    </div>
  );
}