import { can } from '../permissions';
import { useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  flexRender, getCoreRowModel, getFilteredRowModel, getPaginationRowModel, getSortedRowModel, useReactTable,
  type ColumnDef, type SortingState,
} from '@tanstack/react-table';
import { download, get, post, postText } from '../api';
import { isOverdue } from '../CaseTools';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { CaseInput, ImportResult, IncidentRow, IncidentStatus, Priority } from '../types';
import { CaseForm, Dash, Empty, ErrorPanel, LinksBadge, Loading, PageHead, Panel, PriorityTag, StatusTag } from '../ui';
import { incidentPath, isStaff } from '../util';

const PAGE_SIZE = 50;
const ORDER: Priority[] = ['low', 'normal', 'high', 'critical'];

export function IncidentsPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const qc = useQueryClient();
  const { data, error } = useQuery({ queryKey: ['incidents'], queryFn: () => get<{ incidents: IncidentRow[] }>('/incidents') });
  const [sorting, setSorting] = useState<SortingState>([{ id: 'id', desc: true }]);
  const [filter, setFilter] = useState('');
  const [status, setStatus] = useState<'' | IncidentStatus>('');
  const [linked, setLinked] = useState(false);
  const [mine, setMine] = useState(false);
  const [priority, setPriority] = useState<'' | Priority>('');
  const [imported, setImported] = useState<ImportResult | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const staff = isStaff(user?.role);

  const rows = useMemo(
    () => (data?.incidents ?? []).filter((i) =>
      (!status || i.status === status) && (!linked || i.match_count > 0)
      && (!priority || i.priority === priority) && (!mine || i.assignee === user?.username)),
    [data, status, linked, priority, mine, user],
  );
  const columns = useMemo<ColumnDef<IncidentRow>[]>(() => [
    { accessorKey: 'id', header: '#', cell: (c) => <span className="mono dim">{c.row.original.id}</span>, enableGlobalFilter: false },
    { accessorKey: 'title', header: t('common.title'),
      cell: (c) => <Link to={incidentPath(c.row.original.id)} onClick={(e) => e.stopPropagation()}>{c.row.original.title}</Link> },
    { accessorKey: 'status', header: t('common.statusCol'), cell: (c) => <StatusTag status={c.row.original.status} />, enableGlobalFilter: false },
    { accessorKey: 'priority', header: t('cases.priority'), enableGlobalFilter: false,
      sortingFn: (a, b) => ORDER.indexOf(a.original.priority) - ORDER.indexOf(b.original.priority),
      cell: (c) => <><PriorityTag priority={c.row.original.priority} />{isOverdue(c.row.original) && <> <span className="tag overdue">{t('cases.overdue')}</span></>}</> },
    { accessorKey: 'assignee', header: t('cases.assignee'), cell: (c) => c.row.original.assignee ?? <Dash /> },
    { accessorKey: 'indicator_count', header: t('inc.indicatorsShort'), meta: { num: true }, enableGlobalFilter: false },
    { accessorKey: 'match_count', header: t('inc.links'), meta: { num: true }, cell: (c) => <LinksBadge n={c.row.original.match_count} />, enableGlobalFilter: false },
    { accessorKey: 'created_at', header: t('common.created'), cell: (c) => <span className="mono dim">{c.row.original.created_at}</span>, enableGlobalFilter: false },
    { accessorKey: 'created_by', header: t('common.author'), cell: (c) => <span className="dim">{c.row.original.created_by}</span> },
  ], [t]);

  const table = useReactTable({
    data: rows, columns,
    state: { sorting, globalFilter: filter },
    onSortingChange: setSorting,
    onGlobalFilterChange: setFilter,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize: PAGE_SIZE } },
  });

  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;

  const create = async (body: CaseInput) => {
    try {
      const r = await post<{ incident_id: number }>('/incidents', body);
      toast.show(t('inc.created', { id: r.incident_id }));
      await qc.invalidateQueries();
      navigate(incidentPath(r.incident_id));
    } catch (e) { toast.error(e); throw e; }
  };

  const importCsv = async (f: File | undefined) => {
    if (!f) return;
    try {
      const r = await postText<ImportResult>('/import/incidents', await f.text(), 'text/csv');
      setImported(r);
      toast.show(t('cases.imported', { n: r.created }));
      await qc.invalidateQueries();
    } catch (e) { toast.error(e); } finally { if (file.current) file.current.value = ''; }
  };

  const shown = table.getFilteredRowModel().rows.length;
  const pages = Math.max(1, table.getPageCount());
  const page = table.getState().pagination.pageIndex + 1;
  const isNum = (meta: unknown) => (meta as { num?: boolean } | undefined)?.num;

  return (
    <div>
      <PageHead title={t('inc.title')} extra={<>
        <span className="dim mono">{data.incidents.length}</span>
        {staff && (
          <span className="toolbar">
            {can(user, 'reports.export') && <button className="ghost" onClick={() => void download('/export/incidents.csv', 'incidents.csv').catch(toast.error)}>{t('cases.exportCsv')}</button>}
            {can(user, 'incidents.import') && <button className="ghost" title={t('cases.importHint')} onClick={() => file.current?.click()}>{t('cases.importCsv')}</button>}
            <input ref={file} type="file" accept=".csv,text/csv" hidden onChange={(e) => void importCsv(e.target.files?.[0])} />
          </span>
        )}
      </>} />
      {imported && imported.errors.length > 0 && (
        <Panel title={t('cases.importErrors')} right={imported.errors.length} flush={false}>
          <p className="note" style={{ marginTop: 0 }}>{t('cases.importHint')}</p>
          <ul className="import-errors">
            {imported.errors.map((e) => <li key={e.line}>{t('cases.line', { n: e.line })}: {e.message}</li>)}
          </ul>
        </Panel>
      )}
      <div className="grid incident-workspace">
        {can(user, 'incidents.create') ? (
          <details className="incident-create" open={searchParams.get('create') === '1' || undefined}>
            <summary>+ {t('inc.newTitle')}</summary>
            <Panel title={t('inc.newTitle')} flush={false}><CaseForm submitLabel={t('common.create')} onSubmit={create} /></Panel>
          </details>
        ) : can(user, 'requests.create') ? (
          <Panel title={t('inc.reportTitle')} flush={false}>
            <p style={{ marginTop: 0 }}>{t('inc.reportText')}</p>
            <Link to="/requests">{t('dash.submit')} →</Link>
          </Panel>
        ) : null}
        <Panel title={t('inc.allTitle')} right={<span className="mono">{t('common.shown', { n: shown, total: data.incidents.length })}</span>}>
          <div className="filters">
            <input type="search" placeholder={t('inc.filter')} aria-label={t('inc.filter')} value={filter}
              onChange={(e) => { setFilter(e.target.value); table.setPageIndex(0); }} />
            <select aria-label={t('common.statusCol')} value={status}
              onChange={(e) => { setStatus(e.target.value as '' | IncidentStatus); table.setPageIndex(0); }}>
              <option value="">{t('inc.anyStatus')}</option>
              <option value="open">{t('status.open')}</option>
              <option value="closed">{t('status.closed')}</option>
            </select>
            <select aria-label={t('cases.priority')} value={priority}
              onChange={(e) => { setPriority(e.target.value as '' | Priority); table.setPageIndex(0); }}>
              <option value="">{t('cases.anyPriority')}</option>
              {ORDER.map((p) => <option key={p} value={p}>{t('prio.' + p)}</option>)}
            </select>
            {staff && <label className="check"><input type="checkbox" checked={mine} onChange={(e) => { setMine(e.target.checked); table.setPageIndex(0); }} />{t('cases.mine')}</label>}
            <label className="check"><input type="checkbox" checked={linked} onChange={(e) => { setLinked(e.target.checked); table.setPageIndex(0); }} />{t('inc.onlyLinked')}</label>
          </div>
          {data.incidents.length === 0 ? <Empty>{t('inc.empty')}</Empty> : shown === 0 ? <Empty>{t('inc.nothingFound')}</Empty> : (
            <div className="scroll">
              <table>
                <thead>
                  {table.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      {hg.headers.map((h) => {
                        const dir = h.column.getIsSorted();
                        return (
                          <th key={h.id} className={isNum(h.column.columnDef.meta) ? 'num' : undefined}
                            aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : 'none'}>
                            <button type="button" className="sort" onClick={h.column.getToggleSortingHandler()}>
                              {flexRender(h.column.columnDef.header, h.getContext())}
                              <span aria-hidden="true">{dir === 'asc' ? ' ▲' : dir === 'desc' ? ' ▼' : ''}</span>
                            </button>
                          </th>
                        );
                      })}
                    </tr>
                  ))}
                </thead>
                <tbody>
                  {table.getRowModel().rows.map((r) => (
                    <tr key={r.id} className="click" onClick={() => navigate(incidentPath(r.original.id))}>
                      {r.getVisibleCells().map((c) => (
                        <td key={c.id} className={(isNum(c.column.columnDef.meta) ? 'num ' : '') + (c.column.id === 'title' ? 'wrap' : '')}>
                          {flexRender(c.column.columnDef.cell, c.getContext())}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {pages > 1 && (
            <div className="pager">
              <button type="button" className="ghost" disabled={!table.getCanPreviousPage()} onClick={() => table.previousPage()}>← {t('common.prev')}</button>
              <span className="mono dim">{t('common.pageOf', { page, pages })}</span>
              <button type="button" className="ghost" disabled={!table.getCanNextPage()} onClick={() => table.nextPage()}>{t('common.next')} →</button>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
