import React from 'react';
import {afterEach, beforeEach, describe, expect, it, vi} from 'vitest';
import {cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react';
import {App} from './src';
import data from './offline-data.json';

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (input: string) => {
    const url = new URL(input, 'http://localhost');
    if (url.pathname === '/api/v1/meta') {
      return {ok: true, json: async () => ({...data.meta, iteration: 3})};
    }
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const severity = url.searchParams.get('severity');
    const year = url.searchParams.get('year');
    const kev = url.searchParams.get('kev');
    const minimum = url.searchParams.get('min_epss');
    const matching = data.items.filter(row =>
      (!q || row.cve_id.toLowerCase().includes(q) || row.description.toLowerCase().includes(q)) &&
      (!severity || row.severity === severity) &&
      (!year || String(row.published_year) === year) &&
      (!kev || row.kev_status === kev) &&
      (minimum === null || (row.epss_probability !== null && row.epss_probability >= Number(minimum)))
    );
    if (url.pathname === '/api/v1/analytics/severity') {
      const distribution = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'UNKNOWN']
        .map(value => ({severity: value, count: matching.filter(row => row.severity === value).length}));
      return {ok: true, json: async () => ({total: matching.length, distribution})};
    }
    if (url.pathname === '/api/v1/cves') {
      const offset = Number(url.searchParams.get('offset') || 0);
      return {ok: true, json: async () => ({count: matching.length, items: matching.slice(offset, offset + 25)})};
    }
    throw new Error('Unexpected request: ' + url.pathname);
  }));
});

afterEach(() => {
  cleanup();
  delete window.CIVIC_OFFLINE_DATA;
  vi.unstubAllGlobals();
});

function exportUrl() {
  const link = screen.getByRole('link', {name: /Export \d+ matching records as CSV/});
  return new URL(link.getAttribute('href')!, 'http://localhost');
}

describe('Iteration 2 CSV export', () => {
  it('offers all matching records instead of only the visible page', async () => {
    render(<App/>);
    await screen.findByRole('link', {name: 'Export 117 matching records as CSV'});
    expect(exportUrl().pathname).toBe('/api/v1/exports/cves.csv');
    expect(exportUrl().searchParams.has('limit')).toBe(false);
    expect(exportUrl().searchParams.has('offset')).toBe(false);
    expect(screen.getByText('CivicInsight 1.0 · Vulnerability analytics')).toBeTruthy();
  });

  it('keeps the export independent of results pagination', async () => {
    render(<App/>);
    await screen.findByRole('link', {name: 'Export 117 matching records as CSV'});
    fireEvent.click(screen.getByRole('button', {name: 'Next', exact: true}));
    await screen.findByText('26–50 of 117');
    expect(exportUrl().searchParams.has('offset')).toBe(false);
    expect(screen.getByRole('link', {name: 'Export 117 matching records as CSV'})).toBeTruthy();
  });

  it('exports the applied search and filters rather than unsubmitted text', async () => {
    render(<App/>);
    await screen.findByRole('link', {name: 'Export 117 matching records as CSV'});
    fireEvent.change(screen.getByPlaceholderText(/Try CVE/), {target: {value: 'FlyCms'}});
    expect(exportUrl().searchParams.get('q')).toBe('');
    fireEvent.click(screen.getByRole('button', {name: 'Search', exact: true}));
    fireEvent.change(screen.getByLabelText('Severity'), {target: {value: 'MEDIUM'}});
    fireEvent.change(screen.getByLabelText('Publication year'), {target: {value: '2024'}});
    await waitFor(() => {
      expect(exportUrl().searchParams.get('q')).toBe('FlyCms');
      expect(exportUrl().searchParams.get('severity')).toBe('MEDIUM');
      expect(exportUrl().searchParams.get('year')).toBe('2024');
    });
    expect(exportUrl().searchParams.has('offset')).toBe(false);
  });

  it('explains that the offline fallback cannot perform the server export', async () => {
    window.CIVIC_OFFLINE_DATA = data as any;
    render(<App/>);
    await screen.findByText('117');
    const button = screen.getByRole('button', {name: 'Export matching records as CSV'});
    expect(button.hasAttribute('disabled')).toBe(true);
    expect(screen.getByText('CSV export requires the running local application.')).toBeTruthy();
    expect(screen.queryByRole('link', {name: /Export/})).toBeNull();
  });

  it('includes the KEV and EPSS selection in the complete export', async () => {
    render(<App/>);
    await screen.findByRole('link', {name: 'Export 117 matching records as CSV'});
    fireEvent.change(screen.getByLabelText('CISA KEV'), {target: {value: 'not_listed'}});
    fireEvent.change(screen.getByLabelText('Minimum EPSS probability'), {target: {value: '0.01'}});
    await waitFor(() => {
      expect(exportUrl().searchParams.get('kev')).toBe('not_listed');
      expect(exportUrl().searchParams.get('min_epss')).toBe('0.01');
    });
    expect(exportUrl().searchParams.has('offset')).toBe(false);
  });
});
