import { useEffect, useRef, useState, type PointerEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, postFile, postRedactedImage } from './api';
import { Panel } from './ui';

type Region = [number, number, number, number];
interface Detection { width: number; height: number; faces: Region[] }
interface Capabilities { service_up: boolean; faces_available?: boolean }

function rectangle(start: [number, number], end: [number, number]): Region {
  return [Math.min(start[0], end[0]), Math.min(start[1], end[1]), Math.abs(end[0] - start[0]), Math.abs(end[1] - start[1])];
}

export default function FaceRedaction({ id }: { id: number }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const caps = useQuery({ queryKey: ['ocr-capabilities'], queryFn: () => get<Capabilities>('/ocr/capabilities'), enabled: open });
  const [file, setFile] = useState<File | null>(null);
  const [upload, setUpload] = useState<Blob | null>(null);
  const [data, setData] = useState<Detection | null>(null);
  const [regions, setRegions] = useState<Region[]>([]);
  const [mode, setMode] = useState<'blur' | 'mask'>('blur');
  const [source, setSource] = useState<string | null>(null);
  const [output, setOutput] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const [drawing, setDrawing] = useState<Region | null>(null);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => () => { if (source) URL.revokeObjectURL(source); }, [source]);
  useEffect(() => () => { if (output) URL.revokeObjectURL(output); }, [output]);
  const changeRegions = (next: Region[]) => { setRegions(next); setOutput(null); };
  const detect = async () => {
    if (!file || busy) return;
    setError(''); setOutput(null); setData(null); setSource(null); setUpload(null); setRegions([]);
    if (!file.size || file.size > 5 * 1024 * 1024) { setError(t('ocr.fileSize')); return; }
    const mime = ['image/png', 'image/jpeg'].includes(file.type) ? file.type
      : !file.type ? (/\.png$/i.test(file.name) ? 'image/png' : /\.jpe?g$/i.test(file.name) ? 'image/jpeg' : '') : '';
    if (!mime) { setError(t('faces.fileType')); return; }
    setBusy(true);
    try {
      const payload = new Blob([file], { type: mime });
      const result = await postFile<Detection>(`/incidents/${id}/faces/detect`, payload);
      const bitmap = await createImageBitmap(payload);
      let preview: Blob;
      try {
        if (bitmap.width !== result.width || bitmap.height !== result.height) throw new Error(t('faces.orientation'));
        const canvas = document.createElement('canvas');
        canvas.width = bitmap.width; canvas.height = bitmap.height;
        const context = canvas.getContext('2d');
        if (!context) throw new Error(t('faces.orientation'));
        context.fillStyle = '#fff'; context.fillRect(0, 0, bitmap.width, bitmap.height);
        context.drawImage(bitmap, 0, 0);
        preview = await new Promise<Blob>((resolve, reject) => canvas.toBlob((blob) => blob ? resolve(blob) : reject(new Error(t('faces.orientation'))), 'image/png'));
        canvas.width = 0; canvas.height = 0;
      } finally { bitmap.close(); }
      if (!alive.current) return;
      setSource(URL.createObjectURL(preview)); setUpload(payload); setData(result); setRegions(result.faces);
    } catch (e) { if (alive.current) setError(e instanceof Error ? e.message : t('common.error')); }
    finally { if (alive.current) setBusy(false); }
  };
  const process = async () => {
    if (!upload || !regions.length || busy) return;
    setBusy(true); setError(''); setOutput(null);
    try {
      const blob = await postRedactedImage(`/incidents/${id}/faces/redact`, upload, regions, mode);
      if (alive.current) setOutput(URL.createObjectURL(blob));
    } catch (e) { if (alive.current) setError(e instanceof Error ? e.message : t('common.error')); }
    finally { if (alive.current) setBusy(false); }
  };
  const point = (e: PointerEvent<SVGSVGElement>): [number, number] => {
    const bounds = e.currentTarget.getBoundingClientRect();
    return [Math.max(0, Math.min(data!.width, Math.round((e.clientX - bounds.left) / bounds.width * data!.width))),
      Math.max(0, Math.min(data!.height, Math.round((e.clientY - bounds.top) / bounds.height * data!.height)))];
  };
  return <Panel title={t('faces.title')} flush={false}>
    <p className="note" style={{ marginTop: 0 }}>{t('faces.note')}</p>
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t('faces.open')}</summary>
      {(caps.error || (caps.data && (!caps.data.service_up || !caps.data.faces_available))) && <p role="alert">{t('faces.unavailable')}</p>}
      <label htmlFor={'face-file-' + id}>{t('ocr.file')}</label>
      <input id={'face-file-' + id} type="file" accept="image/png,image/jpeg,.png,.jpg,.jpeg" disabled={busy}
        onChange={(e) => { setFile(e.target.files?.[0] ?? null); setSource(null); setOutput(null); setData(null); setUpload(null); setRegions([]); setError(''); }} />
      <p className="note">{t('faces.limits')}</p>
      <div className="actions"><button type="button" disabled={!file || busy || !caps.data?.service_up || !caps.data?.faces_available} onClick={() => void detect()}>{busy ? t('faces.working') : t('faces.detect')}</button></div>
      {error && <p className="wrap" role="alert">{error}</p>}
      {data && source && <div>
        <p role="status">{t('faces.count', { n: regions.length })}</p>
        <p className="note">{t('faces.review')}</p>
        {!regions.length && <p className="note">{t('faces.empty')}</p>}
        <svg data-testid="face-regions" role="img" aria-label={t('faces.preview')} viewBox={`0 0 ${data.width} ${data.height}`}
          style={{ display: 'block', width: '100%', touchAction: 'none', cursor: busy ? 'wait' : 'crosshair', border: '1px solid var(--line2)' }}
          onPointerDown={(e) => {
            if (busy || regions.length >= 100 || (e.pointerType === 'mouse' && e.button !== 0)) return;
            e.currentTarget.setPointerCapture(e.pointerId); setDrag(point(e)); setDrawing(null);
          }}
          onPointerMove={(e) => { if (drag && !busy) setDrawing(rectangle(drag, point(e))); }}
          onPointerUp={(e) => {
            if (drag && !busy) { const next = rectangle(drag, point(e)); if (next[2] >= 4 && next[3] >= 4) changeRegions([...regions, next]); }
            setDrag(null); setDrawing(null);
          }}
          onPointerCancel={() => { setDrag(null); setDrawing(null); }}>
          <image href={source} width={data.width} height={data.height} />
          {[...regions, ...(drawing ? [drawing] : [])].map(([x, y, width, height], n) => <rect key={n} x={x} y={y} width={width} height={height}
            fill="rgba(60,190,230,.2)" stroke="#51e5ff" strokeWidth={Math.max(2, data.width / 250)} pointerEvents="none" />)}
        </svg>
        <p className="note">{t('faces.draw')}</p>
        <details><summary>{t('faces.regions')}</summary>
          <ul>{regions.map((_, n) => <li key={n}>{t('faces.region', { n: n + 1 })} <button type="button" className="ghost" disabled={busy}
            aria-label={t('faces.remove', { n: n + 1 })} onClick={() => changeRegions(regions.filter((_, i) => i !== n))}>{t('common.delete')}</button></li>)}</ul>
        </details>
        <label htmlFor={'face-mode-' + id}>{t('faces.mode')}</label>
        <select id={'face-mode-' + id} value={mode} disabled={busy} onChange={(e) => { setMode(e.target.value as 'blur' | 'mask'); setOutput(null); }}>
          <option value="blur">{t('faces.blur')}</option><option value="mask">{t('faces.mask')}</option>
        </select>
        <div className="actions"><button type="button" disabled={!regions.length || busy} onClick={() => void process()}>{t('faces.process')}</button></div>
      </div>}
      {output && <div>
        <h3>{t('faces.result')}</h3><img src={output} alt={t('faces.result')} style={{ display: 'block', width: '100%' }} />
        <p className="note">{t('faces.checkOutput')}</p>
        <a className="tag" href={output} download="faces-redacted.png">{t('faces.download')}</a>
      </div>}
    </details>
  </Panel>;
}
