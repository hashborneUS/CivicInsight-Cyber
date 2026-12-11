import React from 'react';
import {afterEach, describe, expect, it} from 'vitest';
import {cleanup, fireEvent, render, screen} from '@testing-library/react';
import {App, offlineResponse} from './src';
import data from './offline-data.json';

afterEach(() => {cleanup(); delete window.CIVIC_OFFLINE_DATA;});
function setup() {window.CIVIC_OFFLINE_DATA = structuredClone(data) as any; return render(<App/>);}

describe('Dated KEV and EPSS evidence', () => {
  it('shows provider dates and explains the limited sample', async () => {
    setup();
    await screen.findByText('117');
    expect(screen.getByText(/1,795 catalog entries, 0 matches/)).toBeTruthy();
    expect(screen.getByText(/117 records have scores/)).toBeTruthy();
    expect(screen.getByText(/Catalog absence does not establish absence of exploitation/)).toBeTruthy();
  });

  it('keeps probability, percentile and score date separate in the details', async () => {
    setup();
    await screen.findByText('117');
    fireEvent.change(screen.getByPlaceholderText(/Try CVE/), {target: {value: 'CVE-2024-21732'}});
    fireEvent.click(screen.getByRole('button', {name: 'Search', exact: true}));
    fireEvent.click(await screen.findByRole('button', {name: 'CVE-2024-21732'}));
    await screen.findByRole('dialog');
    expect(screen.getByText('EPSS probability', {selector: 'dt'})).toBeTruthy();
    expect(screen.getByText('EPSS percentile', {selector: 'dt'})).toBeTruthy();
    expect(screen.getByText('0.427%', {selector: 'dd'})).toBeTruthy();
    expect(screen.getByText('37.41 / 100', {selector: 'dd'})).toBeTruthy();
    expect(screen.getByText('EPSS score date', {selector: 'dt'})).toBeTruthy();
  });

  it('handles a zero-match KEV selection without presenting it as a clean assessment', async () => {
    setup();
    await screen.findByText('117');
    fireEvent.change(screen.getByLabelText('CISA KEV'), {target: {value: 'listed'}});
    await screen.findByText('No matching records');
    expect(screen.getByText('0 matching records. Counts follow the current filters.')).toBeTruthy();
    expect(screen.getByText(/Catalog absence does not establish absence of exploitation/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', {name: 'Clear filters'}));
    await screen.findByText(/117 matching records · chart/);
  });

  it('applies an EPSS probability threshold to the same population as the chart', () => {
    window.CIVIC_OFFLINE_DATA = structuredClone(data) as any;
    const listing = offlineResponse('/api/v1/cves?min_epss=0.1&limit=100') as any;
    const chart = offlineResponse('/api/v1/analytics/severity?min_epss=0.1') as any;
    expect(listing.count).toBe(chart.total);
    expect(listing.items.every((row: any) => row.epss_probability >= .1)).toBe(true);
    const absent = structuredClone(data) as any;
    absent.items[0].epss_probability = null;
    window.CIVIC_OFFLINE_DATA = absent;
    const minimumZero = offlineResponse('/api/v1/cves?min_epss=0&limit=100') as any;
    expect(minimumZero.count).toBe(116);
  });
});
