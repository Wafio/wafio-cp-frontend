/**
 * Words for what a service does, shared by the incident queue and the Services list.
 */
import type { BehaviourQuestion, BehaviourState, HostIncident } from '#lib/api.js';
import type { BadgeTone } from '#lib/tone.js';

export const QUESTION_LABEL: Record<BehaviourQuestion, string> = { start: 'Starts', write: 'Writes', connect: 'Connects to' };

export const STATE_LABEL: Record<BehaviourState, string> = { please_check: 'Please check', new: 'New', learned: 'Learned', accepted: 'Accepted' };
export const STATE_TONE: Record<BehaviourState, BadgeTone> = { please_check: 'warning', new: 'warning', learned: 'neutral', accepted: 'info' };

/** The target as a person would say it; most are a path, a program name or an address. */
export function targetText(question: BehaviourQuestion, target: string): string {
  if (question !== 'start') return target;
  if (target === 'temporary file') return 'a file from a temporary folder';
  if (target === 'file in memory') return 'a program held in memory';
  return target.startsWith('bare ') ? `${target.slice(5)} without a command` : target;
}

/** "starts curl", "writes /etc/cron.d/x", "connects to :4444". */
export function actText(question: BehaviourQuestion, target: string): string {
  return `${(QUESTION_LABEL[question] ?? question).toLowerCase()} ${targetText(question, target)}`;
}

/** An act in an incident, "start: curl" and not "starts curl": the call may have failed. */
export function actLabel(question: BehaviourQuestion, target: string): string {
  const verb = { start: 'start', write: 'write', connect: 'connect to' }[question] ?? question;
  return `${verb}: ${targetText(question, target)}`;
}

/** A name longer than this is cut in the middle where it would push the rest of a list or dialog away. */
export const NAME_MAX = 44;

/** What an accept of an act covers, which is more than the one event that was seen. */
export function coveredLabel(question: BehaviourQuestion, target: string): string {
  if (question === 'connect') {
    // A public address is stored as its port alone, with the shell in front when the shell connects itself.
    const port = /^(?:(\S+) )?:(\d+)$/.exec(target);
    if (port) return `connect to: any public address on port ${port[2]}${port[1] ? `, from ${port[1]}` : ''}`;
  }
  if (question === 'start') {
    if (target === 'temporary file') return 'start: any file from a temporary folder';
    if (target === 'file in memory') return 'start: any program held in memory';
    // A shell, runner or downloader is stored by its name alone, without a folder.
    if (/^[^/\s]+$/.test(target)) return `start: any program named ${target}, with any arguments`;
  }
  return actLabel(question, target);
}

/** How wide an accept of these acts is, where the line of an act does not say it. */
export function coverNotes(acts: Pick<Act, 'question' | 'target'>[]): string[] {
  const starts = new Set(acts.filter((a) => a.question === 'start').map((a) => a.target));
  return [
    starts.has('temporary file') ? 'A harmful file in a temporary folder would not be reported for this service either.' : '',
    starts.has('file in memory') ? 'A harmful program held in memory would not be reported for this service either.' : '',
    acts.some((a) => a.question !== 'connect' && a.target.includes('*')) ? '* stands for any number or ID.' : '',
  ].filter(Boolean);
}

/** Focus goes back to where an action began: its button, else its row, else the heading of the list. */
export function returnFocus(from: { button: HTMLButtonElement; row: HTMLElement | null } | null, heading: string): void {
  const button = from?.button.isConnected && !from.button.disabled ? from.button : null;
  const inRow = from?.row?.isConnected ? from.row.querySelector<HTMLElement>('button:not(:disabled), input:not(:disabled)') : null;
  (button ?? inRow ?? document.getElementById(heading))?.focus();
}

/** One thing a service does, as the accept dialog takes it. */
export interface Act {
  id: string;
  service: string;
  question: BehaviourQuestion;
  target: string;
}

type Named = Pick<HostIncident, 'comm' | 'behaviour' | 'behaviour_entries'>;

/** What the incidents name, each entry once: several incidents of a group can name the same one. */
export function namedActs(incidents: ReadonlyArray<Named>): Array<Act & { accepted: boolean }> {
  const acts = new Map<string, Act & { accepted: boolean }>();
  for (const { comm, behaviour_entries } of incidents) {
    for (const e of behaviour_entries ?? []) acts.set(e.id, { id: e.id, service: comm, question: e.question, target: e.target, accepted: e.accepted });
  }
  return [...acts.values()];
}

/** What can be accepted: no accept covers it yet. An overflow incident has no list to accept. */
export function acceptableActs(incidents: ReadonlyArray<Named>): Act[] {
  return namedActs(incidents.filter((i) => i.behaviour && i.behaviour !== 'overflow')).filter((a) => !a.accepted);
}
