import React from 'react';
import {afterEach,describe,it,expect} from 'vitest';
import {render,screen,fireEvent,waitFor,cleanup} from '@testing-library/react';
import {App,offlineResponse} from './src';
import data from './offline-data.json';

afterEach(()=>{cleanup();delete window.CIVIC_OFFLINE_DATA;});
function setup(){window.CIVIC_OFFLINE_DATA=data as any;return render(<App/>);}
describe('CivicInsight interface and offline fallback',()=>{
 it('renders the authentic dataset total and mode',async()=>{setup();await screen.findByText('117');expect(screen.getByText('Offline snapshot viewer · no server connection')).toBeTruthy();});
 it('searches a real CVE and opens source details',async()=>{setup();await screen.findByText('117');fireEvent.change(screen.getByPlaceholderText(/Try CVE/),{target:{value:'CVE-2024-21732'}});fireEvent.click(screen.getByRole('button',{name:'Search',exact:true}));const record=await screen.findByRole('button',{name:'CVE-2024-21732'});fireEvent.click(record);await screen.findByRole('dialog');expect(screen.getByText('nvd@nist.gov')).toBeTruthy();expect(screen.getByRole('link',{name:'Open source record at NVD'}).getAttribute('href')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2024-21732');});
 it('filters critical records with a matching chart denominator',async()=>{setup();await screen.findByText('117');fireEvent.change(screen.getByLabelText('Severity'),{target:{value:'CRITICAL'}});await screen.findByText(/14 matching records · chart/);expect(screen.getByText('14 matching records. Counts follow the current filters.')).toBeTruthy();});
 it('shows an honest empty state for missing scores in this dataset',async()=>{setup();await screen.findByText('117');fireEvent.change(screen.getByLabelText('Severity'),{target:{value:'UNKNOWN'}});await screen.findByText('No matching records');expect(screen.getByText('0 matching records. Counts follow the current filters.')).toBeTruthy();});
 it('handles malformed CVE input and resets',async()=>{setup();await screen.findByText('117');fireEvent.change(screen.getByPlaceholderText(/Try CVE/),{target:{value:'CVE-invalid'}});fireEvent.click(screen.getByRole('button',{name:'Search',exact:true}));await screen.findByRole('alert');fireEvent.click(screen.getByRole('button',{name:'Reset search'}));await screen.findByText(/117 matching records · chart/);});
 it('paginates without dropping the full chart total',async()=>{setup();await screen.findByText('117');fireEvent.click(screen.getByRole('button',{name:'Next',exact:true}));await screen.findByText('26–50 of 117');expect(screen.getByText('117 matching records. Counts follow the current filters.')).toBeTruthy();});
 it('keeps chart totals consistent with snapshot contents',()=>{window.CIVIC_OFFLINE_DATA=data as any;const result=offlineResponse('/api/v1/analytics/severity') as any;expect(result.total).toBe(117);expect(result.distribution.reduce((a:number,d:any)=>a+d.count,0)).toBe(117);});
 it('matches combined keyword and severity filters',()=>{window.CIVIC_OFFLINE_DATA=data as any;const result=offlineResponse('/api/v1/cves?q=FlyCms&severity=MEDIUM&year=2024') as any;expect(result.count).toBeGreaterThan(0);expect(result.items.every((r:any)=>r.severity==='MEDIUM'&&r.description.toLowerCase().includes('flycms'))).toBe(true);});
});
