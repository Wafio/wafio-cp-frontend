/**
 * WAFio API client, matches Go backend (Fiber) endpoints. One module per area
 * under ./api; every public name is re-exported here, so callers import from
 * this file.
 */

export * from './api/session';
export * from './api/client';
export * from './api/streams';
export * from './api/auth';
export * from './api/projects';
export * from './api/waf-events';
export * from './api/firewall';
export * from './api/fleet';
export * from './api/trace';
export * from './api/enforcement';
export * from './api/apps';
export * from './api/app-tls';
export * from './api/app-speed';
export * from './api/app-waf';
export * from './api/good-bots';
export * from './api/hosts';
export * from './api/audit';
export * from './api/waf-agents';
export * from './api/admin';
export * from './api/invites';
export * from './api/members';
export * from './api/detection-rules';
export * from './api/behaviour';
export * from './api/incidents';
export * from './api/custom-rules';
export * from './api/admin-settings';
