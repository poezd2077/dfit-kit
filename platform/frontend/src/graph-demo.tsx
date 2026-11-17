// Страница для проверки визуализатора без ядра и входа: `npm run dev`, затем /graph-demo.html
// (?n=число сетей). В сборку не попадает.
import { createRoot } from 'react-dom/client';
import { HashRouter } from 'react-router-dom';
import './i18n';
import './styles.css';
import GraphView, { hasWebGL } from './GraphView';
import type Sigma from 'sigma';
import type { GraphData, IndicatorType } from './types';

function sample(rings: number): GraphData {
  const nodes: GraphData['nodes'] = [];
  const edges: GraphData['edges'] = [];
  const degree = new Map<string, number>();
  const types: IndicatorType[] = ['phone', 'domain', 'url', 'email', 'username', 'name', 'other'];
  let inc = 0;
  for (let r = 0; r < rings; r++) {
    const shared = [0, 1, 2].map((k) => ({ type: types[(r + k) % 5], value: `ring${r}-${k}.test` }));
    const size = 4 + ((r * 7) % 9);
    for (let i = 0; i < size; i++) {
      const id = `i:${++inc}`;
      nodes.push({ id, kind: 'incident', ref: inc, label: `Инцидент сети ${r}`, status: i % 4 ? 'open' : 'closed' });
      for (const s of shared.slice(0, 1 + (i % 3))) {
        const x = `x:${s.type}:${s.value}`;
        degree.set(x, (degree.get(x) ?? 0) + 1);
        edges.push({ source: id, target: x });
      }
      const own = `x:phone:+7700${r}${i}`;
      degree.set(own, 1);
      edges.push({ source: id, target: own });
    }
  }
  for (const [id, d] of degree) {
    const [, type, ...rest] = id.split(':');
    nodes.push({ id, kind: 'indicator', type: type as IndicatorType, label: rest.join(':'), degree: d });
  }
  return { nodes, edges };
}

// Снимок без окна не захватывает слой WebGL, поэтому сразу после отрисовки
// копируем все слои Sigma в обычный canvas поверх графа (?snap=1).
function snapshot(renderer: Sigma) {
  const out = document.createElement('canvas');
  out.id = 'snap';
  out.style.cssText = 'position:fixed;left:0;top:30px;pointer-events:none;z-index:5';
  document.body.append(out);
  renderer.on('afterRender', () => {
    const layers = Object.values(renderer.getCanvases());
    out.width = layers[0].width; out.height = layers[0].height;
    out.style.width = layers[0].style.width; out.style.height = layers[0].style.height;
    const ctx = out.getContext('2d')!;
    ctx.fillStyle = '#000'; ctx.fillRect(0, 0, out.width, out.height);
    for (const layer of layers) ctx.drawImage(layer, 0, 0);
    const px = ctx.getImageData(0, 0, out.width, out.height).data;
    let lit = 0;
    for (let i = 0; i < px.length; i += 4) if (px[i] + px[i + 1] + px[i + 2] > 60) lit++;
    document.getElementById('info')!.dataset.lit = String(lit);
    document.title = 'lit=' + lit;
  });
}
const params = new URLSearchParams(location.search);

const rings = Number(new URLSearchParams(location.search).get('n') ?? 6);
const data = sample(rings);
createRoot(document.getElementById('root')!).render(
  <HashRouter>
    <div style={{ padding: 8, font: '12px monospace', color: '#85858c' }} id="info">
      WebGL: {String(hasWebGL())} · узлов {data.nodes.length} · связей {data.edges.length}
    </div>
    <GraphView data={data} size="full" tools onReady={params.get('snap') ? snapshot : undefined} />
  </HashRouter>,
);
