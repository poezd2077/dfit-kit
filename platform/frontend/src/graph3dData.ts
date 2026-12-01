import { separateLayout } from './graphLayout';
import type { GraphData, GraphNode } from './types';
import { incidentPath, indicatorPath, networkColor, TYPE_COLORS } from './util';

export interface Point3D { x: number; y: number; z: number }
export interface Node3D extends GraphNode, Point3D {
  center: Point3D; color: string; to: string; neighbors: Set<string>;
  fx?: number; fy?: number; fz?: number;
  vx?: number; vy?: number; vz?: number;
}
export interface Link3D { source: string | Node3D; target: string | Node3D; bridge: boolean }
export const endpointId = (node: string | Node3D) => typeof node === 'string' ? node : node.id;

/** nodeLabel библиотеки принимает HTML, поэтому экранируем все данные пользователя. */
export function escapeGraphLabel(label: string): string {
  const entities: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return label.replace(/[&<>"']/g, (c) => entities[c]);
}

/** Центры на сфере: порядок узлов и фильтрация других сетей не меняют направление сети. */
export function networkCenter(key: string, radius: number): Point3D {
  let hash = 2166136261;
  for (const c of key) hash = Math.imul(hash ^ c.charCodeAt(0), 16777619);
  const u = (hash >>> 0) / 4294967296;
  const v = (Math.imul(hash, 2246822519) >>> 0) / 4294967296;
  const z = 2 * u - 1, angle = v * Math.PI * 2;
  const r = Math.sqrt(1 - z * z) * radius;
  return { x: Math.cos(angle) * r, y: Math.sin(angle) * r, z: z * radius };
}

/** Копии обязательны: движок меняет координаты узлов и концы рёбер. */
export function graph3dData(data: GraphData, colorBy: 'status' | 'network' = 'status') {
  const ordered = { ...data, nodes: [...data.nodes].sort((a,b) => a.id.localeCompare(b.id)),
    edges: [...data.edges].sort((a,b) => a.source.localeCompare(b.source) || a.target.localeCompare(b.target)) };
  const layout = separateLayout(ordered, true);
  const groups = layout.groupOf;
  const centers = new Map(layout.groups.map((g) => [g.key, { x: g.x, y: -g.y, z: networkCenter(g.key, Math.min(120, g.r * 0.7)).z }]));
  const index = new Map<string, Node3D>();
  const nodes = [...data.nodes].sort((a, b) => a.id.localeCompare(b.id)).map((n): Node3D => {
    const center = centers.get(groups.get(n.id) ?? 'singles') ?? { x: 0, y: 0, z: 0 };
    const point = layout.positions.get(n.id) ?? { x: 0, y: 0 };
    const depth = networkCenter(n.id, 35).z;
    const offset = { x: point.x - center.x, y: -point.y - center.y, z: depth };
    const node = { ...n, center, x: center.x + offset.x, y: center.y + offset.y, z: center.z + offset.z,
      fx: center.x + offset.x, fy: center.y + offset.y, fz: center.z + offset.z,
      color: n.kind === 'indicator' ? TYPE_COLORS[n.type ?? 'other'] : colorBy === 'network'
        ? n.network != null ? networkColor(n.network) : '#55555c' : n.status === 'closed' ? '#6a6a72' : '#ececec',
      to: n.kind === 'incident' ? incidentPath(n.ref ?? 0) : indicatorPath(n.type ?? 'other', n.label),
      neighbors: new Set<string>(),
    };
    index.set(n.id, node);
    return node;
  });
  const links: Link3D[] = [];
  for (const e of data.edges) {
    const source = index.get(e.source), target = index.get(e.target);
    if (!source || !target) continue;
    source.neighbors.add(target.id); target.neighbors.add(source.id);
    links.push({ ...e, bridge: groups.get(e.source) !== groups.get(e.target) });
  }
  return { nodes, links };
}
