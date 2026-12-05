import catalog from '../../permissions.json';
import type { User } from './types';
export { catalog as permissionCatalog };
export function effectivePermissions(role: string, overrides: Record<string, boolean> = {}, roleDefaults?: string[]): string[] {
  const result = new Set(catalog.filter((p) => role === 'admin' || (!p.admin_only && (!p.staff_only || role === 'investigator') && (overrides[p.id] ?? (roleDefaults ? roleDefaults.includes(p.id) : p.defaults.includes(role))))).map((p) => p.id));
  for (let i = 0; i < catalog.length; i++) {
    const missing = catalog.filter((p) => result.has(p.id) && p.requires.some((id) => !result.has(id)));
    if (!missing.length) break;
    missing.forEach((p) => result.delete(p.id));
  }
  return [...result];
}
export function can(user: User | null | undefined, permission: string): boolean {
  if (!user || user.must_enroll_2fa) return false;
  // Совместимость со снимками API до появления списка permissions.
  return (user.permissions ?? (user.custom_role ? [] : effectivePermissions(user.role))).includes(permission);
}
export function home(user: User): string {
  return [['dashboard.view','/'],['incidents.view','/incidents'],['requests.view','/requests'],['findings.view','/findings'],['networks.view','/networks'],['services.view','/services'],['users.view','/users'],['audit.view','/audit']].find(([p]) => can(user,p))?.[1] ?? '/profile';
}

// Зависимости видны в черновике: включение добавляет необходимые права, выключение снимает зависимые.
export function toggleRolePermission(current: string[], id: string, enabled: boolean): string[] {
  const next = new Set(current);
  if (enabled) {
    const add = (key: string) => { if (next.has(key)) return; next.add(key); catalog.find((p)=>p.id===key)?.requires.forEach(add); };
    add(id);
  } else {
    next.delete(id);
    for(let i=0;i<catalog.length;i++) {
      const remove=catalog.filter((p)=>next.has(p.id) && p.requires.some((r)=>!next.has(r)));
      if(!remove.length) break;
      remove.forEach((p)=>next.delete(p.id));
    }
  }
  return [...next].sort();
}
