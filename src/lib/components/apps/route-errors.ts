/**
 * 409 answers of application and route writes: the server tells a
 * taken listen address (LISTEN_HOST_TAKEN, another application on the same
 * WAF agent) apart from a duplicate application name (CONFLICT). Used by the
 * create flows, the Routing tab and the WAF-agent assignment.
 */

import { pathRowFieldOf, type PathUpstreamKey, type RouteField } from './route-model';
import { PATH_UPSTREAMS_PART, agentRefusalText } from './speed';

export interface AppWriteError {
  error?: string;
  code?: string;
  status?: number;
  /** AGENT_TOO_OLD, FEATURE_UNSUPPORTED: the agent and the parts it cannot run. */
  agent?: string;
  feature?: string;
  parts?: string[];
}

export const LISTEN_HOST_TAKEN_MESSAGE =
  'Another application on this WAF agent already uses this listen address. Choose another host or port.';
export const APP_NAME_TAKEN_MESSAGE = 'An application with this name already exists in this project.';

const PATH_SERVER_ERROR = /^path_upstreams(?:\[(\d+)\]\.(path|upstream_url|fcgi_doc_root|fcgi_index))?:\s*([\s\S]*)$/;

/**
 * Field of a 400 INVALID_PROXY_CONFIG message about the paths list, such as
 * `path_upstreams[1].upstream_url: Write http:// or https:// ...`, with the sentence that goes under it. A message
 * for the whole list (`path_upstreams: Up to 32 paths.`) belongs to the section. Null for any other message.
 */
export function pathUpstreamsErrorField(message: string | null | undefined): { field: RouteField; message: string } | null {
  const match = PATH_SERVER_ERROR.exec((message ?? '').trim());
  if (!match) return null;
  return { field: match[1] === undefined ? 'pathUpstreams' : pathRowFieldOf(Number(match[1]), match[2] as PathUpstreamKey), message: match[3] };
}

/**
 * Message for a failed application/route write. `nameHint` is appended to the
 * duplicate-name message (e.g. how to assign the existing app instead).
 */
export function appWriteErrorMessage(err: AppWriteError | null | undefined, fallback: string, nameHint = ''): string {
  if (err?.code === 'LISTEN_HOST_TAKEN') return LISTEN_HOST_TAKEN_MESSAGE;
  // An agent can be too old for the path prefix or for backends by path, and the answer names which.
  const agentText = agentRefusalText(err, err?.feature === PATH_UPSTREAMS_PART ? undefined : 'the path prefix');
  if (agentText) return agentText;
  if (err?.code === 'CONFLICT') return nameHint ? `${APP_NAME_TAKEN_MESSAGE} ${nameHint}` : APP_NAME_TAKEN_MESSAGE;
  return err?.error || fallback;
}
