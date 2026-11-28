import { describe, expect, it } from 'vitest';
import {
  IN_RUSSIA_INSIDE,
  communityListLabel,
  communityListOptions,
  russiaInsideOverlap,
  withRussiaInsideLabels,
} from '../communityLists';
import { DOMAIN_LIST_OPTIONS } from '../../constants';
import type { Podkop } from '../types';

const BUILT_IN = Object.keys(DOMAIN_LIST_OPTIONS);

function catalogue(released: string[]): Podkop.CommunityLists {
  return {
    lists: [
      ...BUILT_IN,
      ...released.filter((name) => !BUILT_IN.includes(name)),
    ],
    built_in: BUILT_IN,
    released,
  };
}

describe('communityListOptions', () => {
  it('offers the lists the page knows without an answer, google_meet among them', () => {
    const options = communityListOptions(null);
    expect(options.map(([name]) => name)).toEqual(BUILT_IN);
    expect(options).toContainEqual(['google_meet', 'Google Meet']);
  });

  it('offers the built-in names before a release was asked for', () => {
    const options = communityListOptions({
      lists: ['youtube', 'discord'],
      built_in: ['youtube', 'discord'],
      released: [],
    });
    // in the order of the page
    expect(options).toEqual([
      ['youtube', 'Youtube'],
      ['discord', 'Discord'],
    ]);
  });

  it('offers the lists of the release: the known ones with their labels in their order, the new ones after by their names', () => {
    const options = communityListOptions(
      catalogue([
        'zeta_new',
        'youtube',
        'russia_inside',
        'alpha_new',
        'Bad-Name',
      ]),
    );
    expect(options).toEqual([
      ['russia_inside', 'Russia inside'],
      ['youtube', 'Youtube'],
      ['alpha_new', 'alpha_new'],
      ['zeta_new', 'zeta_new'],
    ]);
  });

  it('leaves out a built-in list the release no longer has', () => {
    const names = communityListOptions(catalogue(['youtube'])).map(
      ([name]) => name,
    );
    expect(names).toEqual(['youtube']);
  });
});

describe('communityListLabel', () => {
  it('labels a known list and names a new one as it is', () => {
    expect(communityListLabel('twitter')).toBe('Twitter (X)');
    expect(communityListLabel('google_meet')).toBe('Google Meet');
    expect(communityListLabel('brand_new_list')).toBe('brand_new_list');
  });
});

describe('Russia inside', () => {
  it('holds the lists it held before, not google_meet', () => {
    expect(IN_RUSSIA_INSIDE).toContain('youtube');
    expect(IN_RUSSIA_INSIDE).toContain('anime');
    expect(IN_RUSSIA_INSIDE).not.toContain('google_meet');
    expect(IN_RUSSIA_INSIDE).not.toContain('telegram');
    expect(IN_RUSSIA_INSIDE).not.toContain('russia_outside');
  });

  it('takes off what it holds and the other regional lists, keeps a new list', () => {
    expect(
      russiaInsideOverlap([
        'russia_inside',
        'youtube',
        'telegram',
        'google_meet',
        'ukraine_inside',
        'brand_new_list',
      ]),
    ).toEqual({
      kept: ['russia_inside', 'telegram', 'google_meet', 'brand_new_list'],
      removed: ['youtube', 'ukraine_inside'],
    });
  });

  it('changes nothing without Russia inside', () => {
    expect(russiaInsideOverlap(['youtube', 'anime'])).toEqual({
      kept: ['youtube', 'anime'],
      removed: [],
    });
  });

  it('names the offered lists that go with it, a new one too', () => {
    const labels = withRussiaInsideLabels(
      communityListOptions(
        catalogue([
          'russia_inside',
          'youtube',
          'telegram',
          'google_meet',
          'brand_new_list',
          'ukraine_inside',
        ]),
      ),
    );
    expect(labels).toEqual(['Telegram', 'Google Meet', 'brand_new_list']);
  });
});
