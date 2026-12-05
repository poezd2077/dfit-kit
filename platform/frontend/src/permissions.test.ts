import { describe, it, expect } from 'vitest';
import { can, home, effectivePermissions, permissionCatalog } from './permissions';
import type { User } from './types';
const user = (role: User['role'], permissions?: string[]): User => ({id:1,username:'test',email:null,role,permissions});
describe('права доступа', () => {
  it('каталог согласован и зависимости известны', () => {
    const ids=permissionCatalog.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of permissionCatalog) {
      expect(Object.keys(p.labels).sort()).toEqual(['en','kk','ru']);
      p.requires.forEach((id) => expect(ids).toContain(id));
    }
    expect(effectivePermissions('admin').length).toBe(ids.length);
    expect(effectivePermissions('investigator')).toContain('osint.run');
    expect(effectivePermissions('investigator')).not.toContain('services.manage');
  });
  it('запрет раздела закрывает зависимые действия, предоставление не обходит роль', () => {
    const denied=effectivePermissions('investigator',{'incidents.view':false,'services.view':true,'services.manage':true,'permissions.manage':true});
    expect(denied).not.toContain('incidents.edit');expect(denied).not.toContain('networks.view');
    expect(denied).toContain('services.manage');expect(denied).not.toContain('permissions.manage');
    expect(effectivePermissions('user',{'osint.run':true,'indicators.view':true})).not.toContain('osint.run');
  });
  it('серверный список прав определяет меню и доступ независимо от роли', () => {
    expect(can(user('investigator',[]),'incidents.edit')).toBe(false);
    expect(home(user('investigator',['requests.view']))).toBe('/requests');
    expect(home(user('user',[]))).toBe('/profile');
    expect(can({...user('admin'),must_enroll_2fa:true},'services.view')).toBe(false);
  });
});

it('пользовательская роль имеет явный набор прав и поддерживает зависимые флажки', async () => {
  const { toggleRolePermission } = await import('./permissions');
  expect(effectivePermissions('investigator',{},[])).toEqual([]);
  expect(effectivePermissions('investigator',{},['incidents.view'])).toEqual(['incidents.view']);
  const selected=toggleRolePermission([],'requests.accept',true);
  expect(selected).toEqual(expect.arrayContaining(['requests.accept','requests.view','incidents.create','incidents.view','indicators.manage','indicators.view']));
  expect(toggleRolePermission(selected,'incidents.view',false)).not.toContain('requests.accept');
  expect(effectivePermissions('investigator',{'incidents.view':false},['incidents.view','indicators.view'])).toEqual([]);
});
