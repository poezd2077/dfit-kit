import { assignGroups } from './graphLayout';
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

/** Равномерная сфера Фибоначчи: соседние номера сетей не слипаются в одном секторе. */
function spherePoint(index: number, count: number, radius: number): Point3D {
  if (count <= 1) return { x: 0, y: 0, z: 0 };
  const y = 1 - 2 * (index + 0.5) / count;
  const r = Math.sqrt(1 - y * y) * radius;
  const angle = index * Math.PI * (3 - Math.sqrt(5));
  return { x: Math.cos(angle) * r, y: y * radius, z: Math.sin(angle) * r };
}

/** Копии обязательны: движок меняет координаты узлов и концы рёбер. */
export function graph3dData(data: GraphData, colorBy: 'status' | 'network' = 'status') {
  const ordered = [...data.nodes].sort((a,b) => a.id.localeCompare(b.id));
  const groups = assignGroups({ ...data, nodes: ordered }, true);
  const members = new Map<string, GraphNode[]>();
  const neighbors = new Map<string, string[]>();
  for (const e of data.edges) {
    if (!neighbors.has(e.target)) neighbors.set(e.target, []);
    neighbors.get(e.target)!.push(e.source);
  }
  for (const n of ordered) {
    const key = groups.get(n.id) ?? 'singles';
    if (!members.has(key)) members.set(key, []);
    members.get(key)!.push(n);
  }
  const keys = [...members.keys()].sort();
  const radii = new Map(keys.map((key) => [key, 60 + 16 * Math.sqrt(members.get(key)!.length)]));
  const radius = keys.length <= 1 ? 0 : Math.max(100, Math.max(...radii.values()) * Math.sqrt(keys.length) * 1.15);
  const centers = new Map(keys.map((key, i) => [key, spherePoint(i, keys.length, radius)]));
  const offsets = new Map<string, Point3D>();
  for (const key of keys) {
    const local = members.get(key)!;
    const r = radii.get(key)!;
    const incidents = local.filter((n) => n.kind === 'incident');
    const indicators = local.filter((n) => n.kind === 'indicator');
    incidents.forEach((n, i) => offsets.set(n.id, spherePoint(i, incidents.length, r * 0.85)));
    const hubs = indicators.filter((n) => (neighbors.get(n.id)?.length ?? 0) > 1);
    hubs.forEach((n, i) => offsets.set(n.id, spherePoint(i, hubs.length, r * 0.3)));
    const leaves = indicators.filter((n) => !offsets.has(n.id));
    leaves.forEach((n, i) => {
      const parent = offsets.get(neighbors.get(n.id)?.[0] ?? '');
      const delta = spherePoint(i, Math.max(2, leaves.length), r * 0.15);
      offsets.set(n.id, parent ? { x: parent.x + delta.x, y: parent.y + delta.y, z: parent.z + delta.z } : delta);
    });
  }
  const index = new Map<string, Node3D>();
  const nodes = [...data.nodes].sort((a, b) => a.id.localeCompare(b.id)).map((n): Node3D => {
    const center = centers.get(groups.get(n.id) ?? 'singles') ?? { x: 0, y: 0, z: 0 };
    const offset = offsets.get(n.id) ?? { x: 0, y: 0, z: 0 };
    const node = { ...n, center, x: center.x + offset.x, y: center.y + offset.y, z: center.z + offset.z,
      fx: center.x + offset.x, fy: center.y + offset.y, fz: center.z + offset.z,
      color: n.kind === 'indicator' ? TYPE_COLORS[n.type ?? 'other'] : colorBy === 'network'
        ? n.network != null ? networkColor(n.network) : '#55555c' : n.status === 'closed' ? '#8a9db3' : '#dceeff',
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
