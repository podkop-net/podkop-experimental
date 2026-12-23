import { readFileSync } from 'fs';
import { join } from 'path';
import type { Podkop } from '../../../types';

// Answers of the method rules, recorded from the backend of 0.8.29 in a container of OpenWrt with
// servers that were stopped, started and chosen by hand (2026-12-22): what each was made by is its key.
const answers: Record<string, Podkop.RulesReport> = JSON.parse(
  readFileSync(join(__dirname, 'rulesAnswers.json'), 'utf8'),
);

export function recorded(name: string): Podkop.RulesReport {
  if (!answers[name]) throw new Error(`no recorded answer ${name}`);
  return structuredClone(answers[name]);
}

export const recordedNames = Object.keys(answers);

// the settings those answers are of, as far as the page reads them
export function model(
  change: Partial<Podkop.ConfigModel> = {},
): Podkop.ConfigModel {
  return {
    rules: ['a', 'b', 'c', 'd', 'x', 'nolist', 'dev'].map((name) => ({
      '.name': name,
    })),
    sources: [
      { '.name': 'own', type: 'links', label: 'Own', link: ['ss://x@y:1'] },
      { '.name': 'spare', type: 'links', label: 'Spare', link: ['ss://x@y:2'] },
      { '.name': 'many', type: 'subscription', label: 'Many', url: 'http://m' },
      { '.name': 'ss', type: 'json', label: 'Shadow', outbound_json: '{}' },
      { '.name': 'tls', type: 'json', label: 'Tls', outbound_json: '{}' },
      { '.name': 'box', type: 'json', label: 'Box', outbound_json: '{}' },
    ],
    members: [
      { '.name': 'm1', section: 'a', role: 'server', source: 'own' },
      { '.name': 'm2', section: 'b', role: 'server', source: 'many' },
      { '.name': 'm3', section: 'a', role: 'server', source: 'box' },
    ],
    ...change,
  };
}
