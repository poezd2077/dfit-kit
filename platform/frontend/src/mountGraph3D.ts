// Пакетная отрисовка: один вызов GPU для всех узлов и один для всех связей.
import {
  Box3, BufferAttribute, BufferGeometry, Color, Float32BufferAttribute, InstancedMesh, LineBasicMaterial,
  LineSegments, Matrix4, MeshBasicMaterial, PerspectiveCamera, Raycaster, Scene,
  Sphere, SphereGeometry, Vector2, Vector3, WebGLRenderer,
} from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { endpointId, graph3dData, type Node3D } from './graph3dData';
import type { GraphData } from './types';
import { networkColor } from './util';

interface Options {
  colorBy: 'status' | 'network';
  onOpen: (path: string) => void;
  onUnavailable: () => void;
}
export function mountGraph3D(el: HTMLElement, data: GraphData, opts: Options) {
  const renderer = new WebGLRenderer({ antialias: data.nodes.length < 900, alpha: false, powerPreference: 'high-performance' });
  const resources: { dispose(): void }[] = [];
  const listeners: (() => void)[] = [];
  let dead = false, frame = 0;
  const destroy = () => {
    if (dead) return;
    dead = true;
    cancelAnimationFrame(frame);
    for (const remove of listeners) remove();
    for (const resource of resources.reverse()) resource.dispose();
    renderer.dispose(); renderer.forceContextLoss();
    el.replaceChildren();
  };
  try {
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, data.nodes.length > 900 ? 1 : 1.5));
    renderer.setClearColor('#0b1119');
    const canvas = renderer.domElement;
    canvas.style.cssText = 'display:block;width:100%;height:100%;touch-action:none;cursor:grab';
    const tip = document.createElement('div');
    tip.className = 'float-tooltip-kap graph-tooltip'; tip.hidden = true;
    el.append(canvas, tip);
    const scene = new Scene();
    const camera = new PerspectiveCamera(45, 1, 0.1, 100000);
    const controls = new OrbitControls(camera, canvas);
    controls.enableDamping = true; controls.dampingFactor = 0.16;
    controls.rotateSpeed = 0.7; controls.zoomSpeed = 0.9;
    resources.push(controls);
    const { nodes, links } = graph3dData(data, opts.colorBy);
    const byId = new Map(nodes.map((n, i) => [n.id, i]));
    const nodeRadius = (n: Node3D) => n.kind === 'incident' ? 5.5 : 5 + Math.min(4, Math.sqrt(n.degree ?? 1) * 0.7);
    const geometry = new SphereGeometry(1, nodes.length > 1200 ? 6 : 10, nodes.length > 1200 ? 4 : 7);
    // Без освещения: цвета типов не тускнеют на обратной стороне сферы.
    const material = new MeshBasicMaterial({ color: '#ffffff' });
    resources.push(geometry, material);
    const mesh = new InstancedMesh(geometry, material, nodes.length);
    resources.push(mesh);
    const matrix = new Matrix4(), color = new Color();
    const positions = nodes.map((n) => new Vector3(n.x, n.y, n.z));
    const bounds = new Box3();
    nodes.forEach((n, i) => {
      const r = nodeRadius(n);
      matrix.makeScale(r, r, r).setPosition(positions[i]);
      mesh.setMatrixAt(i, matrix); mesh.setColorAt(i, color.set(n.color));
      bounds.expandByPoint(positions[i]);
    });
    mesh.instanceMatrix.needsUpdate = true;
    scene.add(mesh);
    const endpoints = links.map((l) => [byId.get(endpointId(l.source))!, byId.get(endpointId(l.target))!] as const);
    const coordinates = new Float32Array(links.length * 6), shades = new Float32Array(links.length * 6);
    endpoints.forEach(([a, b], i) => { positions[a].toArray(coordinates, i * 6); positions[b].toArray(coordinates, i * 6 + 3); });
    const linesGeometry = new BufferGeometry();
    const lineColors = new BufferAttribute(shades, 3);
    linesGeometry.setAttribute('position', new Float32BufferAttribute(coordinates, 3));
    linesGeometry.setAttribute('color', lineColors);
    const linesMaterial = new LineBasicMaterial({ vertexColors: true });
    resources.push(linesGeometry, linesMaterial);
    scene.add(new LineSegments(linesGeometry, linesMaterial));
    let hovered: Node3D | null = null;
    const paint = (node: Node3D | null) => {
      hovered = node;
      nodes.forEach((n, i) => {
        const lit = !node || n.id === node.id || node.neighbors.has(n.id);
        color.set(n.id === node?.id ? '#ffffff' : lit ? n.color : '#263b4f');
        mesh.setColorAt(i, color);
      });
      links.forEach((l, i) => {
        const lit = !node || endpointId(l.source) === node.id || endpointId(l.target) === node.id;
        color.set(!lit ? '#1d2d3c' : node ? '#bfddf3' : l.bridge ? '#ffbc66' : '#527694');
        color.toArray(shades, i * 6); color.toArray(shades, i * 6 + 3);
      });
      mesh.instanceColor!.needsUpdate = true; lineColors.needsUpdate = true;
    };
    paint(null);
    const center = bounds.getCenter(new Vector3());
    const radius = Math.max(45, ...positions.map((p) => p.distanceTo(center))) + 15;
    let tween: { from: Vector3; to: Vector3; target: Vector3; began: number; duration: number } | null = null;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const wake = () => { if (!dead && !document.hidden && !frame) frame = requestAnimationFrame(render); };
    const fit = (duration = reduced ? 0 : 300) => {
      const halfFov = camera.fov * Math.PI / 360;
      const distance = radius / Math.sin(Math.min(halfFov, Math.atan(Math.tan(halfFov) * camera.aspect))) * 1.1;
      const direction = camera.position.clone().sub(controls.target);
      if (direction.lengthSq() < 1) direction.set(0, 0.15, 1);
      const target = center.clone().add(direction.normalize().multiplyScalar(distance));
      controls.minDistance = Math.max(10, radius * 0.1); controls.maxDistance = distance * 8;
      camera.far = Math.max(20000, distance * 12); camera.updateProjectionMatrix();
      if (!duration) { camera.position.copy(target); controls.target.copy(center); tween = null; controls.update(); }
      else tween = { from: camera.position.clone(), to: target, target: controls.target.clone(), began: performance.now(), duration };
      wake();
    };
    const raycaster = new Raycaster(), pointer = new Vector2(), sphere = new Sphere(), hit = new Vector3();
    const pick = (x: number, y: number): Node3D | null => {
      const rect = canvas.getBoundingClientRect();
      pointer.set((x - rect.left) / rect.width * 2 - 1, -(y - rect.top) / rect.height * 2 + 1);
      camera.updateMatrixWorld();
      raycaster.setFromCamera(pointer, camera);
      let closest = Infinity, result: Node3D | null = null;
      nodes.forEach((n, i) => {
        sphere.center.copy(positions[i]);
        const pixelSize = camera.position.distanceTo(positions[i]) * Math.tan(camera.fov * Math.PI / 360) * 12 / rect.height;
        sphere.radius = Math.max(nodeRadius(n), pixelSize);
        if (raycaster.ray.intersectSphere(sphere, hit)) {
          const d = camera.position.distanceToSquared(hit);
          if (d < closest) { closest = d; result = n; }
        }
      });
      return result;
    };
    let pending: { x: number; y: number } | null = null;
    let down: { x: number; y: number } | null = null;
    let interacting = false, frames = 0;
    const hover = (n: Node3D | null) => {
      if (hovered?.id === n?.id) return;
      paint(n); canvas.style.cursor = n ? 'pointer' : 'grab';
      tip.textContent = n ? n.kind === 'incident' ? `#${n.ref} · ${n.label}` : n.label : '';
      tip.hidden = !n;
    };
    function render(now: number) {
      frame = 0;
      if (dead || document.hidden) return;
      if (tween) {
        const t = Math.min(1, (now - tween.began) / tween.duration), eased = 1 - (1 - t) ** 3;
        camera.position.lerpVectors(tween.from, tween.to, eased);
        controls.target.lerpVectors(tween.target, center, eased);
        if (t === 1) tween = null;
      }
      controls.update();
      if (pending && !interacting) {
        hover(pick(pending.x, pending.y));
        const rect = canvas.getBoundingClientRect();
        tip.style.left = Math.max(8, Math.min(rect.width - 330, pending.x - rect.left + 14)) + 'px';
        tip.style.top = Math.max(8, Math.min(rect.height - 60, pending.y - rect.top + 14)) + 'px';
        pending = null;
      }
      renderer.render(scene, camera);
      // Метрики фактического рендера — для проверки больших наборов в браузерных тестах.
      el.dataset.drawCalls = String(renderer.info.render.calls);
      el.dataset.renderFrames = String(++frames);
      if (tween) wake();
    }
    const bind = (target: EventTarget, name: string, handler: EventListener) => {
      target.addEventListener(name, handler); listeners.push(() => target.removeEventListener(name, handler));
    };
    bind(canvas, 'pointermove', ((e: PointerEvent) => { if (!down && !interacting) { pending = { x: e.clientX, y: e.clientY }; wake(); } }) as EventListener);
    bind(canvas, 'pointerleave', () => { pending = null; hover(null); wake(); });
    bind(canvas, 'pointerdown', ((e: PointerEvent) => { if (e.button === 0) down = { x: e.clientX, y: e.clientY }; }) as EventListener);
    bind(canvas, 'pointerup', ((e: PointerEvent) => {
      if (down && e.button === 0 && Math.hypot(e.clientX - down.x, e.clientY - down.y) < 5) {
        const n = pick(e.clientX, e.clientY); if (n) opts.onOpen(n.to);
      }
      down = null;
    }) as EventListener);
    bind(canvas, 'pointercancel', () => { down = null; pending = null; });
    const start = () => { interacting = true; tween = null; pending = null; hover(null); canvas.style.cursor = 'grabbing'; };
    const end = () => { canvas.style.cursor = 'grab'; interacting = false; wake(); };
    controls.addEventListener('change', wake); controls.addEventListener('start', start); controls.addEventListener('end', end);
    listeners.push(() => { controls.removeEventListener('change', wake); controls.removeEventListener('start', start); controls.removeEventListener('end', end); });
    bind(document, 'visibilitychange', () => {
      if (document.hidden) { cancelAnimationFrame(frame); frame = 0; }
      else wake();
    });
    bind(canvas, 'webglcontextlost', (e) => { e.preventDefault(); destroy(); opts.onUnavailable(); });
    let first = true;
    const resize = () => {
      if (dead || !el.clientWidth || !el.clientHeight) return;
      renderer.setSize(el.clientWidth, el.clientHeight, false);
      camera.aspect = el.clientWidth / el.clientHeight; camera.updateProjectionMatrix();
      if (first) { first = false; camera.position.set(0, radius * 0.15, radius * 3); fit(0); }
      wake();
    };
    const observer = new ResizeObserver(resize); observer.observe(el); listeners.push(() => observer.disconnect());
    resize(); fit();
    const setColorBy = (mode: 'status' | 'network') => {
      for (const n of nodes) if (n.kind === 'incident') n.color = mode === 'network'
        ? n.network != null ? networkColor(n.network) : '#94a6b8'
        : n.status === 'closed' ? '#8a9db3' : '#dceeff';
      paint(hovered); wake();
    };
    return { fit: () => fit(), destroy, setColorBy };
  } catch (error) { destroy(); throw error; }
}
