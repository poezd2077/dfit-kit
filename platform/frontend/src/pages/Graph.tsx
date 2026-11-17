import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get } from '../api';
import GraphView from '../GraphView';
import type { GraphData } from '../types';
import { ErrorPanel, Loading } from '../ui';

export default function GraphPage() {
  const { t } = useTranslation();
  const { data, error } = useQuery({ queryKey: ['graph'], queryFn: () => get<GraphData>('/graph') });
  const [colorBy, setColorBy] = useState<'status' | 'network'>('network');
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <div className="viz full"><Loading /></div>;
  return (
    <div className="graph-page">
      <GraphView data={data} size="full" tools colorBy={colorBy} />
      <label className="color-by">
        {t('net.colorBy')}
        <select value={colorBy} onChange={(e) => setColorBy(e.target.value as 'status' | 'network')}>
          <option value="network">{t('net.byNetwork')}</option>
          <option value="status">{t('net.byStatus')}</option>
        </select>
      </label>
      {data.truncated && <div className="truncated">{t('graph.truncated')}</div>}
    </div>
  );
}
