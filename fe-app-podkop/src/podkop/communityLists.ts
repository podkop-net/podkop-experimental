import {
  ALLOWED_WITH_RUSSIA_INSIDE,
  DOMAIN_LIST_OPTIONS,
  REGIONAL_OPTIONS,
} from '../constants';
import { Podkop } from './types';

// The community lists are those of the latest release of allow-domains, which the backend asks
// for (community_lists): the names the code knows keep their labels and what it knows of them
// (the regional lists go one at a time, Russia inside holds some of the others); a name it does
// not know is shown as it is and goes with any other, Russia inside too (were it in Russia inside,
// it would only be there twice).

const LABELS: Record<string, string> = DOMAIN_LIST_OPTIONS;
const NAME = /^[a-z0-9_]{1,64}$/;

// the lists Russia inside holds already: podkop does not let them be chosen with it
export const IN_RUSSIA_INSIDE = Object.keys(LABELS).filter(
  (key) =>
    !ALLOWED_WITH_RUSSIA_INSIDE.includes(key) &&
    !REGIONAL_OPTIONS.includes(key),
);

export function communityListLabel(name: string): string {
  return LABELS[name] || name;
}

// The lists offered, [name, label]: those of the release the backend keeps, or the built-in ones
// before it was asked (and without an answer, those the page knows); the names the page knows in
// its order, then the new ones, sorted. A list of the settings that is not offered is still shown
// by the field, by its name.
export function communityListOptions(
  catalogue?: Podkop.CommunityLists | null,
): Array<[string, string]> {
  let offered = Object.keys(LABELS);
  if (
    catalogue &&
    Array.isArray(catalogue.released) &&
    catalogue.released.length
  ) {
    offered = catalogue.released;
  } else if (
    catalogue &&
    Array.isArray(catalogue.built_in) &&
    catalogue.built_in.length
  ) {
    offered = catalogue.built_in;
  }
  const known = Object.keys(LABELS).filter((name) => offered.includes(name));
  const added = offered
    .filter((name) => !(name in LABELS) && NAME.test(name))
    .filter((name, index, all) => all.indexOf(name) === index)
    .sort();
  return [...known, ...added].map((name) => [name, communityListLabel(name)]);
}

// With Russia inside the lists it holds already are taken off, and the other regional lists; a
// list the page does not know stays.
export function russiaInsideOverlap(values: string[]): {
  kept: string[];
  removed: string[];
} {
  if (!values.includes('russia_inside')) {
    return { kept: values, removed: [] };
  }
  const removed = values.filter(
    (value) =>
      value !== 'russia_inside' &&
      (IN_RUSSIA_INSIDE.includes(value) || REGIONAL_OPTIONS.includes(value)),
  );
  return {
    kept: values.filter((value) => !removed.includes(value)),
    removed,
  };
}

// The labels of the lists offered that may be chosen with Russia inside.
export function withRussiaInsideLabels(
  options: Array<[string, string]>,
): string[] {
  return options
    .filter(
      ([name]) =>
        name !== 'russia_inside' &&
        !IN_RUSSIA_INSIDE.includes(name) &&
        !REGIONAL_OPTIONS.includes(name),
    )
    .map(([, label]) => label);
}
