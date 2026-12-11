import React, {useEffect, useRef, useState} from 'react';
import {createRoot} from 'react-dom/client';
import type {FormEvent} from 'react';

type Snapshot = {source_date: string; source_url: string; retrieved_at: string; source_sha256: string; source_records: number; matched_records: number};
type CVE = {
  cve_id: string; description: string; published: string; modified: string; published_year: number;
  status: string; severity: string; score: number | null; cvss_version: string | null;
  metric_source: string | null; vector: string | null; nvd_url: string; references?: string[];
  kev_status?: 'listed' | 'not_listed' | 'unknown'; kev_date_added?: string | null;
  kev_source_date?: string | null; epss_probability?: number | null;
  epss_percentile?: number | null; epss_date?: string | null;
  kev_evidence?: {vendor: string; product: string; required_action: string; due_date: string; ransomware_use: string} | null;
};
type Listing = {count: number; items: CVE[]};
type Distribution = {total: number; distribution: {severity: string; count: number}[]};
type Meta = {
  database: string; total_records: number; dataset_window: string; retrieval_date: string;
  published_years: number[];
  last_import: {raw_records: number; rejected: number; source_sha256: string; imported_at: string} | null;
  enrichment?: {kev: Snapshot | null; epss: Snapshot | null};
};
declare global {interface Window {CIVIC_OFFLINE_DATA?: {meta: Meta; items: CVE[]}}}

const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'UNKNOWN'];
const shortDate = (value?: string | null) => value ? value.slice(0, 10) : 'not loaded';
const percentage = (value?: number | null) => value == null ? 'Not available' :
  (value * 100).toLocaleString('en-US', {maximumFractionDigits: 4}) + '%';
const percentile = (value?: number | null) => value == null ? 'Not available' :
  (value * 100).toLocaleString('en-US', {maximumFractionDigits: 2}) + ' / 100';
const kevLabel = (status?: string) => status === 'listed' ? 'Listed in KEV' :
  status === 'not_listed' ? 'Not in imported catalog' : 'Evidence unavailable';

export function offlineResponse(url: string): unknown {
  const data = window.CIVIC_OFFLINE_DATA!;
  const request = new URL(url, 'http://localhost');
  const params = request.searchParams;
  if (request.pathname === '/api/v1/meta') return {...data.meta, database: 'offline snapshot viewer'};
  if (request.pathname.startsWith('/api/v1/cves/')) {
    const id = decodeURIComponent(request.pathname.split('/').pop()!).toUpperCase();
    const row = data.items.find(cve => cve.cve_id === id);
    if (!row) throw new Error('CVE not present in this bounded snapshot');
    return row;
  }
  const q = (params.get('q') ?? '').toLowerCase();
  if (q.startsWith('cve-') && !/^cve-\d{4}-\d{4,}$/.test(q)) throw new Error('Use a full CVE identifier or a keyword.');
  const severity = params.get('severity') ?? '';
  const year = params.get('year') ?? '';
  const kev = params.get('kev') ?? '';
  const minimum = params.get('min_epss');
  const matching = data.items.filter(cve =>
    (!q || cve.cve_id.toLowerCase().includes(q) || cve.description.toLowerCase().includes(q)) &&
    (!severity || cve.severity === severity) && (!year || String(cve.published_year) === year) &&
    (!kev || (cve.kev_status ?? 'unknown') === kev) &&
    (minimum === null || (cve.epss_probability != null && cve.epss_probability >= Number(minimum)))
  );
  if (request.pathname === '/api/v1/analytics/severity') return {
    total: matching.length, distribution: severities.map(value => ({severity: value, count: matching.filter(cve => cve.severity === value).length}))
  };
  const offset = Number(params.get('offset') ?? 0);
  return {count: matching.length, items: matching.slice(offset, offset + Number(params.get('limit') ?? 25))};
}

async function get<T>(url: string, signal?: AbortSignal): Promise<T> {
  if (window.CIVIC_OFFLINE_DATA) return offlineResponse(url) as T;
  const response = await fetch(url, {signal});
  const body = await response.json();
  if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : 'Check the search fields and try again.');
  return body;
}

export function App() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [listing, setListing] = useState<Listing>({count: 0, items: []});
  const [chart, setChart] = useState<Distribution>({total: 0, distribution: []});
  const [draft, setDraft] = useState('');
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [year, setYear] = useState('');
  const [kev, setKev] = useState('');
  const [minimum, setMinimum] = useState('');
  const [offset, setOffset] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState<CVE | null>(null);
  const [detailError, setDetailError] = useState('');
  const [detailLoading, setDetailLoading] = useState(false);
  const detailRequest = useRef(0);
  const closeButton = useRef<HTMLButtonElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {get<Meta>('/api/v1/meta').then(setMeta).catch(reason => setError(reason.message));}, []);
  useEffect(() => {
    const abort = new AbortController();
    setLoading(true); setError('');
    const params = new URLSearchParams({q: query, severity, limit: '25', offset: String(offset)});
    if (year) params.set('year', year);
    if (kev) params.set('kev', kev);
    if (minimum) params.set('min_epss', minimum);
    Promise.all([get<Listing>('/api/v1/cves?' + params, abort.signal), get<Distribution>('/api/v1/analytics/severity?' + params, abort.signal)])
      .then(([records, distribution]) => {setListing(records); setChart(distribution);})
      .catch(reason => {if (reason.name !== 'AbortError') setError(reason.message);})
      .finally(() => {if (!abort.signal.aborted) setLoading(false);});
    return () => abort.abort();
  }, [query, severity, year, kev, minimum, offset, refresh]);

  useEffect(() => {
    if (!selected) return;
    closeButton.current?.focus();
    const escape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {setSelected(null); previousFocus.current?.focus();}
    };
    document.addEventListener('keydown', escape);
    return () => document.removeEventListener('keydown', escape);
  }, [selected]);

  function submit(event: FormEvent) {
    event.preventDefault(); setQuery(draft.trim()); setOffset(0); setRefresh(value => value + 1);
  }
  function clear() {
    setDraft(''); setQuery(''); setSeverity(''); setYear(''); setKev(''); setMinimum('');
    setOffset(0); setRefresh(value => value + 1);
  }
  function closeDetail() {setSelected(null); previousFocus.current?.focus();}
  async function detail(cve: CVE) {
    previousFocus.current = document.activeElement as HTMLElement;
    const token = ++detailRequest.current;
    setDetailLoading(true); setDetailError('');
    try {
      const result = await get<CVE>('/api/v1/cves/' + cve.cve_id);
      if (token === detailRequest.current) setSelected(result);
    } catch (reason) {
      if (token === detailRequest.current) setDetailError((reason as Error).message);
    } finally {
      if (token === detailRequest.current) setDetailLoading(false);
    }
  }

  const maximum = Math.max(1, ...chart.distribution.map(row => row.count));
  const exportParams = new URLSearchParams({q: query, severity});
  if (year) exportParams.set('year', year);
  if (kev) exportParams.set('kev', kev);
  if (minimum) exportParams.set('min_epss', minimum);
  const kevSnapshot = meta?.enrichment?.kev;
  const epssSnapshot = meta?.enrichment?.epss;

  return <>
    <header><div className="brand">CivicInsight <strong>Cyber</strong></div>
      <span>{window.CIVIC_OFFLINE_DATA ? 'Offline snapshot viewer · no server connection' : 'CivicInsight 1.0 · Vulnerability analytics'}</span>
    </header>
    <main>
      <section className="intro"><div><p className="eyebrow">VULNERABILITY EXPLORER</p><h1>Published records, with evidence.</h1>
        <p>Review CVSS severity, CISA catalog evidence and dated EPSS estimates for the same records.</p></div>
        <div className="snapshot"><strong>{meta?.total_records ?? '…'}</strong><span>active records in this snapshot</span></div>
      </section>
      <aside className="provenance"><strong>NVD snapshot</strong>
        <span>{meta?.dataset_window ?? 'Loading dataset information'} · Retrieved {meta?.retrieval_date ?? '…'} · {meta?.last_import?.rejected ?? '…'} rejected records excluded</span>
        <span>Database: {meta?.database ?? '…'}</span>
      </aside>
      <section className="evidence-summary" aria-label="Evidence snapshot dates">
        <p><strong>CISA KEV</strong> {kevSnapshot ? `Catalog ${shortDate(kevSnapshot.source_date)}. ${kevSnapshot.source_records.toLocaleString('en-US')} catalog entries, ${kevSnapshot.matched_records} matches in this NVD sample.` : 'Catalog not loaded. KEV status is unknown.'}</p>
        <p><strong>FIRST EPSS</strong> {epssSnapshot ? `Scores dated ${shortDate(epssSnapshot.source_date)}. ${epssSnapshot.matched_records} records have scores.` : 'Scores not loaded. Missing scores remain unavailable.'}</p>
        <p className="scope">The NVD publication window and the later evidence dates describe different snapshots. Catalog absence does not establish absence of exploitation.</p>
      </section>
      <form onSubmit={submit} className="filters">
        <label className="search">CVE ID or keyword<input value={draft} onChange={event => setDraft(event.target.value)} maxLength={120} placeholder="Try CVE-2024-21732 or WordPress"/></label>
        <label>Severity<select aria-label="Severity" value={severity} onChange={event => {setSeverity(event.target.value); setOffset(0);}}><option value="">All severities</option>{severities.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>Publication year<select aria-label="Publication year" value={year} onChange={event => {setYear(event.target.value); setOffset(0);}}><option value="">All years</option>{meta?.published_years.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>CISA KEV<select aria-label="CISA KEV" value={kev} onChange={event => {setKev(event.target.value); setOffset(0);}}>
          <option value="">All catalog statuses</option><option value="listed">Listed in KEV</option><option value="not_listed">Not in imported catalog</option><option value="unknown">Evidence unavailable</option>
        </select></label>
        <label>Minimum EPSS probability<select aria-label="Minimum EPSS probability" value={minimum} onChange={event => {setMinimum(event.target.value); setOffset(0);}}>
          <option value="">Any probability</option><option value="0.01">1% or higher</option><option value="0.1">10% or higher</option><option value="0.5">50% or higher</option>
        </select></label>
        <button type="submit">Search</button><button type="button" className="secondary" onClick={clear}>Reset</button>
      </form>
      <div role="status" className="status">{loading ? 'Loading records…' : error ? 'Search needs attention' : `${listing.count} matching records · chart includes all matching records`}</div>
      <div className="export"><div>{window.CIVIC_OFFLINE_DATA || loading || error ?
        <button type="button" className="secondary" disabled>Export matching records as CSV</button> :
        <a className="exportlink" href={'/api/v1/exports/cves.csv?' + exportParams} download>Export {listing.count} matching records as CSV</a>}
      </div><p>{window.CIVIC_OFFLINE_DATA ? 'CSV export requires the running local application.' : 'The export includes all matching records, the applied filters and separate source dates for NVD, KEV and EPSS. Formula-like text receives a tab prefix for spreadsheet viewing.'}</p></div>
      {error && <div role="alert" className="error">{error} <button onClick={clear}>Reset search</button></div>}
      {detailError && <p role="alert" className="error">{detailError}</p>}{detailLoading && <p role="status">Loading CVE detail…</p>}
      {!error && <section className="workspace" aria-busy={loading}>
        <div className="results"><h2>Vulnerability records</h2>
          {!loading && listing.count === 0 ? <div className="empty"><h3>No matching records</h3>
            <p>This snapshot covers a limited publication period. A missing match does not establish that a vulnerability is absent from NVD.</p>
            <button className="secondary" onClick={clear}>Clear filters</button></div> : <>
            <div className="tablewrap"><table><thead><tr><th>CVE identifier</th><th>Severity</th><th>CVSS</th><th>CISA KEV</th><th>EPSS probability</th><th>Description</th></tr></thead>
              <tbody>{listing.items.map(cve => <tr key={cve.cve_id}>
                <td><button className="cvelink" onClick={() => detail(cve)}>{cve.cve_id}</button><small>Published {shortDate(cve.published)}</small></td>
                <td><span className={'severity ' + cve.severity.toLowerCase()}>{cve.severity}</span></td>
                <td><strong>{cve.score === null ? 'N/A' : cve.score.toFixed(1)}</strong><small>{cve.cvss_version ? 'v' + cve.cvss_version : 'No supported score'}</small></td>
                <td className="catalog-status"><span className={cve.kev_status === 'listed' ? 'kev-listed' : ''}>{kevLabel(cve.kev_status)}</span><small>{shortDate(cve.kev_source_date)}</small></td>
                <td className="epss-value"><strong>{percentage(cve.epss_probability)}</strong><small>Percentile {percentile(cve.epss_percentile)}</small><small>{shortDate(cve.epss_date)}</small></td>
                <td className="description"><div>{cve.description}</div></td>
              </tr>)}</tbody></table></div>
            <nav className="pagination" aria-label="Results pages"><button className="secondary" disabled={offset === 0 || loading} onClick={() => setOffset(value => Math.max(0, value - 25))}>Previous</button>
              <span>{listing.count ? offset + 1 : 0}–{Math.min(offset + 25, listing.count)} of {listing.count}</span>
              <button className="secondary" disabled={offset + 25 >= listing.count || loading} onClick={() => setOffset(value => value + 25)}>Next</button></nav>
          </>}
        </div>
        <aside className="analytics"><h2>Severity distribution</h2><p className="chartscope">{chart.total} matching records. Counts follow the current filters.</p>
          <figure aria-label="Severity counts for all matching records">{chart.distribution.map(row => <div className="barrow" key={row.severity}>
            <div><span>{row.severity}</span><strong>{row.count}</strong></div><div className="bartrack"><div className={'bar ' + row.severity.toLowerCase()} style={{width: (row.count / maximum * 100) + '%'}}/></div>
          </div>)}<figcaption>Missing or unsupported CVSS scores remain UNKNOWN. Zero means no matching records in this snapshot.</figcaption></figure>
          <p className="note">EPSS probability estimates observed exploitation over the next 30 days. Its percentile compares that score with other scored CVEs. These values do not establish exposure in your organization.</p>
        </aside>
      </section>}
      <footer><p>Public sources: <a href="https://nvd.nist.gov/" target="_blank" rel="noreferrer">NIST NVD</a>, <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer">CISA KEV</a> and <a href="https://www.first.org/epss/" target="_blank" rel="noreferrer">FIRST EPSS</a>.</p>
        <details><summary>Dataset provenance and limitations</summary>
          <p>NVD publication window: January 1–2, 2024 UTC. CVSS selection: v3.1, then v3.0, then v4.0. Primary NVD metrics take precedence within a version. All supplied metrics remain available through the API. A CVE identifier's year may differ from its publication year.</p>
          <p>NVD snapshot SHA-256: <code>{meta?.last_import?.source_sha256 ?? 'unavailable'}</code></p>
          <p>CISA source: {kevSnapshot ? <a href={kevSnapshot.source_url} target="_blank" rel="noreferrer">{kevSnapshot.source_url}</a> : 'not loaded'}. Retrieved {kevSnapshot?.retrieved_at ?? 'not available'}. SHA-256: <code>{kevSnapshot?.source_sha256 ?? 'unavailable'}</code></p>
          <p>FIRST scores: {shortDate(epssSnapshot?.source_date)}. Retrieved {epssSnapshot?.retrieved_at ?? 'not available'}. Batch fingerprint: <code>{epssSnapshot?.source_sha256 ?? 'unavailable'}</code>. The manifest records each original response's hash.</p>
          <p>No asset scanning, inventory matching or authentication. Public exploitation evidence and forecasts require local asset context before a remediation decision. Run locally for the demonstration.</p>
        </details>
      </footer>
    </main>
    {selected && <div className="overlay" onClick={event => {if (event.target === event.currentTarget) closeDetail();}}>
      <section role="dialog" aria-modal="true" aria-labelledby="detail-title" className="detail">
        <button className="close secondary" ref={closeButton} onClick={closeDetail}>Close</button>
        <p className="eyebrow">NVD RECORD</p><h2 id="detail-title">{selected.cve_id}</h2>
        <p><span className={'severity ' + selected.severity.toLowerCase()}>{selected.severity}</span> <strong>{selected.score === null ? 'Score unavailable' : `CVSS ${selected.cvss_version}: ${selected.score.toFixed(1)}`}</strong></p>
        <p className="detaildescription">{selected.description}</p>
        <dl><dt>Published UTC</dt><dd>{selected.published}</dd><dt>Last modified UTC</dt><dd>{selected.modified}</dd>
          <dt>Scoring source</dt><dd>{selected.metric_source ?? 'Not available'}</dd><dt>Vector</dt><dd><code>{selected.vector ?? 'Not available'}</code></dd><dt>NVD status</dt><dd>{selected.status}</dd></dl>
        <h3>Exploitation evidence</h3><dl><dt>CISA KEV status</dt><dd>{kevLabel(selected.kev_status)}</dd>
          <dt>KEV catalog date</dt><dd>{shortDate(selected.kev_source_date)}</dd>
          {selected.kev_evidence && <><dt>Added to KEV</dt><dd>{selected.kev_date_added}</dd><dt>Vendor and product</dt><dd>{selected.kev_evidence.vendor}, {selected.kev_evidence.product}</dd>
            <dt>CISA action</dt><dd>{selected.kev_evidence.required_action}</dd><dt>CISA listed due date</dt><dd>{selected.kev_evidence.due_date}. Applicability depends on the organization and directive.</dd></>}
          <dt>EPSS probability</dt><dd>{percentage(selected.epss_probability)}</dd><dt>EPSS percentile</dt><dd>{percentile(selected.epss_percentile)}</dd><dt>EPSS score date</dt><dd>{shortDate(selected.epss_date)}</dd>
        </dl><p className="note">A missing EPSS score is unavailable, not zero. Not appearing in the imported KEV catalog does not establish that a vulnerability has never been exploited.</p>
        <a className="sourcebutton" href={selected.nvd_url} target="_blank" rel="noreferrer">Open source record at NVD</a>
        <h3>Published references</h3><ul>{selected.references?.slice(0, 5).map(url => <li key={url}><a href={url} target="_blank" rel="noreferrer">{url}</a></li>)}</ul>
        <p className="note">Confirm affected products and local exposure before deciding what to remediate.</p>
      </section>
    </div>}
  </>;
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<App/>);
