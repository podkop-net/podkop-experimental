import { describe, expect, it } from 'vitest';
import {
  checkedAgo,
  cureBadge,
  cureChoice,
  cureHint,
  cureLabel,
  forceDetectProblem,
  isWeakVerdict,
  otherWay,
  setCureProblem,
  stopsChecks,
  suggestMaskProblem,
  takesWholeHello,
  throughName,
  validMaskName,
  verdictChip,
  verdictLines,
} from '../helpers/verdictText';
import type { Podkop } from '../../../types';

const verdict = (
  block: Podkop.Block,
  source: 'passive' | 'active',
  extra: Partial<Podkop.Verdict> = {},
): Podkop.Verdict => ({ block, source, ...extra });

describe('verdictChip', () => {
  it.each<
    [Podkop.Block, 'passive' | 'active', Podkop.VerdictNote[], string, string]
  >([
    ['none', 'active', [], 'ok', 'ok'],
    ['limit', 'passive', [], 'limit?', 'warn'],
    ['limit', 'active', [], 'limit', 'warn'],
    ['freeze', 'active', ['cured'], 'freeze', 'warn'],
    ['freeze', 'active', ['hello_in_use'], 'freeze', 'error'],
    ['freeze', 'active', ['stand_in'], 'freeze', 'warn'],
    ['freeze', 'active', ['stand_in', 'cured'], 'freeze', 'warn'],
    ['wrongparams', 'active', [], 'settings', 'error'],
    ['rejected', 'active', [], 'refused', 'error'],
    ['hellodrop', 'passive', [], 'no TLS', 'error'],
    ['hellodrop', 'active', [], 'no TLS', 'error'],
    ['pathblock', 'active', [], 'no path', 'error'],
    ['dead', 'active', [], 'no answer', 'muted'],
    ['unreachable', 'active', [], 'no answer', 'muted'],
    ['unreachable', 'active', ['relay_silent'], 'no answer', 'muted'],
    ['unreachable', 'passive', [], 'test failed', 'muted'],
    ['unknown', 'active', ['inconclusive'], 'details', 'neutral'],
    ['unknown', 'active', ['probe_hello_refused'], 'details', 'neutral'],
    ['unknown', 'passive', ['handshake_failed'], 'details', 'neutral'],
    [
      'unknown',
      'passive',
      ['handshake_failed', 'needs_mlkem'],
      'details',
      'neutral',
    ],
    ['hellodrop', 'passive', ['needs_mlkem'], 'no TLS', 'error'],
    ['wrongparams', 'active', ['tls_cert'], 'certificate', 'error'],
    ['hellodrop', 'active', ['upgrade_in_dial'], 'no answer', 'error'],
    ['unknown', 'active', ['server_silent'], 'no answer', 'error'],
    [
      'hellodrop',
      'active',
      ['upgrade_in_dial', 'relay_silent'],
      'no answer',
      'error',
    ],
    ['hellodrop', 'active', ['relay_silent'], 'no TLS', 'error'],
  ])('%s from %s with %j', (block, source, notes, label, tone) => {
    expect(verdictChip(verdict(block, source, { notes }))).toEqual({
      label,
      tone,
    });
  });

  it('has no chip for what has nothing to tell', () => {
    expect(verdictChip(undefined)).toBeUndefined();
    expect(verdictChip(verdict('none', 'passive'))).toBeUndefined();
    expect(
      verdictChip(verdict('none', 'passive', { notes: ['needs_mlkem'] })),
    ).toBeUndefined();
    expect(verdictChip(verdict('unknown', 'passive'))).toBeUndefined();
  });

  it.each<[Podkop.Block, Podkop.VerdictNote[]]>([
    ['unknown', ['needs_mlkem']],
    ['unknown', ['fp_switched']],
    ['unknown', ['needs_mlkem', 'fp_switched']],
    ['none', ['fp_switched']],
    ['none', ['needs_mlkem', 'fp_switched']],
  ])('has no chip for a passive %s with only %j', (block, notes) => {
    expect(verdictChip(verdict(block, 'passive', { notes }))).toBeUndefined();
  });

  it('never draws a freeze from what the traffic shows', () => {
    expect(verdictChip(verdict('freeze', 'passive'))).toBeUndefined();
  });

  it.each<[Podkop.Block, Podkop.VerdictNote[]]>([
    ['unknown', ['inconclusive']],
    ['unknown', ['target_failed']],
    ['unknown', ['probe_hello_refused']],
    ['unreachable', ['uplink_down']],
    ['unreachable', ['dns_failed']],
  ])('has the neutral chip for a weak %s with %j', (block, notes) => {
    const weak = verdict(block, 'active', { notes });
    expect(isWeakVerdict(weak)).toBe(true);
    expect(verdictChip(weak)).toEqual({ label: 'details', tone: 'neutral' });
  });

  it('keeps the chip of wrong parameters when the clock is suspect', () => {
    const clock = verdict('wrongparams', 'active', {
      notes: ['clock_suspect'],
    });
    expect(isWeakVerdict(clock)).toBe(true);
    expect(verdictChip(clock)).toEqual({ label: 'settings', tone: 'error' });
    const cert = verdict('wrongparams', 'active', {
      notes: ['clock_suspect', 'tls_cert'],
    });
    expect(isWeakVerdict(cert)).toBe(true);
    expect(verdictChip(cert)).toEqual({ label: 'certificate', tone: 'error' });
  });

  it('takes as weak only what a probe said with one of those notes', () => {
    expect(
      isWeakVerdict(verdict('unknown', 'active', { notes: ['server_silent'] })),
    ).toBe(true);
    expect(isWeakVerdict(undefined)).toBe(false);
    expect(isWeakVerdict(verdict('wrongparams', 'active'))).toBe(false);
    expect(
      isWeakVerdict(verdict('wrongparams', 'active', { notes: ['tls_cert'] })),
    ).toBe(false);
    expect(
      isWeakVerdict(verdict('unknown', 'passive', { notes: ['inconclusive'] })),
    ).toBe(false);
  });
});

describe('verdictLines', () => {
  const ALL_NOTES: Podkop.VerdictNote[] = [
    'needs_mlkem',
    'fp_switched',
    'handshake_failed',
    'clock_suspect',
    'burst_any_fp',
    'uplink_down',
    'dns_failed',
    'target_failed',
    'inconclusive',
    'server_silent',
    'some_lost',
    'through_detour',
    'not_applicable',
    'probe_hello_refused',
    'stand_in',
  ];

  it.each(ALL_NOTES)('has a line of the note %s', (note) => {
    const lines = verdictLines(verdict('unknown', 'active', { notes: [note] }));
    expect(lines).toHaveLength(1);
    expect(lines[0]).not.toMatch(/%[sd]/);
  });

  it.each<
    [Podkop.Block, 'passive' | 'active', Partial<Podkop.Verdict>, string]
  >([
    ['limit', 'passive', { kb: 18 }, 'cut at about 18 KB, and none'],
    ['limit', 'active', { kb: 18 }, 'cut at about 18 KB: this is'],
    [
      'freeze',
      'active',
      { fp: 'chrome', notes: ['cured'] },
      'Fingerprint chrome',
    ],
    ['wrongparams', 'active', {}, 'the fault is on the server'],
    ['rejected', 'active', {}, 'closed the requests without an answer'],
    ['rejected', 'active', {}, 'a server with no way out looks the same'],
    ['hellodrop', 'active', {}, 'gets no answer. It looks like a block'],
    ['pathblock', 'active', {}, 'through another server'],
    ['dead', 'active', { n: 2 }, 'other servers (2)'],
    ['unreachable', 'active', {}, 'does not answer from this router'],
    ['unreachable', 'passive', {}, 'The URL test of this server failed'],
    ['none', 'active', {}, 'went through in full'],
  ])('tells %s from %s', (block, source, extra, text) => {
    expect(verdictLines(verdict(block, source, extra)).join(' ')).toContain(
      text,
    );
  });

  it('tells the lost test connections beside a working server', () => {
    const lines = verdictLines(
      verdict('none', 'active', { notes: ['some_lost'] }),
    );
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain('went through in full');
    expect(lines[1]).toContain('Some of the test connections');
  });

  // engine r35: the search for a hello that passes is always on, so there is nothing to turn on. What
  // matters is whether the connections send the frozen hello
  it('tells of a freeze whether the connections send the frozen hello', () => {
    const line = (...notes: Podkop.VerdictNote[]) => {
      const lines = verdictLines(
        verdict('freeze', 'active', { fp: 'chrome', notes }),
      );
      expect(lines[0]).toContain('Fingerprint chrome does not pass or hangs');
      expect(lines.join(' ')).not.toMatch(/fallback/i);
      return lines;
    };
    expect(line('cured')).toEqual([
      expect.stringContaining('already use another fingerprint, nothing needs'),
    ]);
    expect(line('hello_in_use')).toEqual([
      expect.stringMatching(
        /use this very fingerprint, so pages may hang .* Choose a treatment below\.$/,
      ),
    ]);
    expect(line()).toEqual([
      expect.stringMatching(/It looks like a DPI block by fingerprint\.$/),
    ]);
    const [, stoodIn] = line('stand_in');
    expect(stoodIn).toContain('stood in for it');
  });

  it('tells a certificate apart from REALITY', () => {
    const reality = verdictLines(verdict('wrongparams', 'active'));
    expect(reality).toHaveLength(1);
    expect(reality[0]).toContain('REALITY check failed');
    const cert = verdictLines(
      verdict('wrongparams', 'active', { notes: ['tls_cert'] }),
    );
    expect(cert).toHaveLength(1);
    expect(cert[0]).toContain('certificate did not pass');
    expect(cert[0]).not.toContain('REALITY');
    const clock = verdictLines(
      verdict('wrongparams', 'active', {
        notes: ['clock_suspect', 'tls_cert'],
      }),
    );
    expect(clock).toHaveLength(2);
    expect(clock[0]).toContain('certificate did not pass');
    expect(clock[1]).toContain('clock');
  });

  it('replaces the line of a hello drop by what was found', () => {
    const line = (notes: Podkop.VerdictNote[]) => {
      const lines = verdictLines(
        verdict('hellodrop', 'active', { notes, n: 2 }),
      );
      expect(lines).toHaveLength(1);
      return lines[0];
    };
    // the line of what was found, then the one of the relay
    const relaySilent = (notes: Podkop.VerdictNote[]) => {
      const lines = verdictLines(
        verdict('hellodrop', 'active', { notes, n: 2 }),
      );
      expect(lines).toHaveLength(2);
      return lines[0];
    };
    expect(relaySilent(['relay_silent'])).toContain(
      'through another server either',
    );
    expect(relaySilent(['relay_silent'])).not.toContain('SNI');
    expect(line(['upgrade_in_dial'])).toContain('WebSocket/HTTP upgrade');
    expect(line(['upgrade_in_dial'])).not.toContain('SNI');
    // both: the relay says more
    expect(relaySilent(['upgrade_in_dial', 'relay_silent'])).toBe(
      relaySilent(['relay_silent']),
    );
  });

  it('tells the four cases of a passive limit, with a button or without', () => {
    const line = (notes: Podkop.VerdictNote[]) =>
      verdictLines(verdict('limit', 'passive', { kb: 18, notes }))[0];
    expect(line([])).toContain('Several connections were cut at about 18 KB');
    expect(line([])).toContain('Check server');
    expect(line(['through_detour'])).toContain('Several connections');
    expect(line(['through_detour'])).not.toContain('Check server');
    expect(line(['download_test'])).toContain('download test of the group');
    expect(line(['download_test'])).not.toContain('short responses');
    expect(line(['download_test'])).toContain('Check server');
    const both = verdictLines(
      verdict('limit', 'passive', {
        kb: 18,
        notes: ['download_test', 'through_detour'],
      }),
    );
    expect(both[0]).toContain('stopped at about 18 KB');
    expect(both[0]).not.toContain('Check server');
    expect(both[1]).toContain('reached through another one');
    expect(both).toHaveLength(2);
  });

  it('tells a download test that stopped before the answer (engine r31) without a size', () => {
    const line = (notes: Podkop.VerdictNote[]) =>
      verdictLines(verdict('limit', 'passive', { notes }))[0];
    expect(line(['download_test'])).toContain('stopped before the answer came');
    expect(line(['download_test'])).not.toContain('0 KB');
    expect(line(['download_test'])).toContain('Check server');
    expect(line(['download_test', 'through_detour'])).not.toContain(
      'Check server',
    );
  });

  it('tells a throttled server by its speed, with nothing to press', () => {
    const lines = verdictLines(
      verdict('throttle', 'passive', { kbs: 11, notes: ['download_test'] }),
    );
    expect(lines[0]).toContain('at about 11 KB/s');
    expect(lines[0]).not.toContain('Check server');
    expect(
      verdictChip(verdict('throttle', 'passive', { kbs: 11 })),
    ).toMatchObject({ label: 'slowed?', tone: 'warn' });
  });

  it('says a block is no block only where there is none', () => {
    const text = 'This is not a block';
    const line = (block: Podkop.Block) =>
      verdictLines(verdict(block, 'passive', { notes: ['needs_mlkem'] })).join(
        ' ',
      );
    expect(line('unknown')).toContain(text);
    expect(line('none')).toContain(text);
    for (const block of ['hellodrop', 'unreachable', 'limit'] as const) {
      expect(line(block)).toContain('only connections with ML-KEM');
      expect(line(block)).not.toContain(text);
    }
  });

  it('tells a relay may show the address where one was used', () => {
    for (const block of ['pathblock', 'dead'] as const) {
      expect(verdictLines(verdict(block, 'active')).join(' ')).toContain(
        'whose operator can see',
      );
    }
    expect(
      verdictLines(
        verdict('hellodrop', 'active', { notes: ['relay_silent'] }),
      ).join(' '),
    ).toContain('whose operator can see');
    expect(
      verdictLines(verdict('hellodrop', 'active')).join(' '),
    ).not.toContain('whose operator can see');
  });

  it('does not call a server off for one server that gets no answer from it', () => {
    const lines = verdictLines(
      verdict('unreachable', 'active', { notes: ['relay_silent'], n: 1 }),
    );
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain('through another server of yours');
    expect(lines[0]).toContain('may itself be unstable');
    expect(lines[0]).not.toMatch(/ off|blocked|%[sd]/);
    expect(lines[1]).toContain('whose operator can see');
    expect(
      isWeakVerdict(
        verdict('unreachable', 'active', { notes: ['relay_silent'] }),
      ),
    ).toBe(false);
  });

  it('names no fault of a server that TCP reaches, for one relay', () => {
    const line = (n: number, notes: Podkop.VerdictNote[] = ['relay_silent']) =>
      verdictLines(verdict('hellodrop', 'active', { notes, n }));
    for (const lines of [
      line(1),
      line(1, ['upgrade_in_dial', 'relay_silent']),
    ]) {
      expect(lines).toHaveLength(2);
      expect(lines[0]).toContain('through another server of yours either');
      expect(lines[0]).toContain('may itself be unstable');
      expect(lines[0]).not.toContain('fault');
      expect(lines[1]).toContain('whose operator can see');
    }
    expect(line(2)[0]).toContain('It looks like a fault of the server');
    expect(line(2)[0]).not.toContain('unstable');
    // the chip stays: the hello did get no answer
    expect(
      verdictChip(
        verdict('hellodrop', 'active', { notes: ['relay_silent'], n: 1 }),
      )?.label,
    ).toBe('no TLS');
  });

  it('keeps it open that a dead server works from another network', () => {
    const line = verdictLines(verdict('dead', 'active', { n: 2 }))[0];
    expect(line).toBe(
      'The server does not answer from here or through your other servers (2). It may be off, or its address may be closed to these networks; from another network it may work.',
    );
    expect(line).not.toContain('blocked');
  });

  it('tells a failed URL test by what the backend measures', () => {
    expect(verdictLines(verdict('unreachable', 'passive'))).toEqual([
      'The URL test of this server failed, and no connection opened since then has received data. Press “Check server” to learn why.',
    ]);
  });

  it('says the server works on the fallback only where no fault is told', () => {
    const line = (block: Podkop.Block, source: 'passive' | 'active') =>
      verdictLines(
        verdict(block, source, { fp: 'firefox', notes: ['fp_switched'] }),
      ).join(' ');
    for (const [block, source] of [
      ['none', 'passive'],
      ['none', 'active'],
      ['unknown', 'passive'],
    ] as const) {
      expect(line(block, source)).toContain(
        'The server works through the fallback fingerprint firefox.',
      );
    }
    for (const [block, source] of [
      ['unreachable', 'passive'],
      ['limit', 'passive'],
    ] as const) {
      expect(line(block, source)).toContain(
        'The server is reached through the fallback fingerprint firefox.',
      );
      expect(line(block, source)).not.toContain('works through');
    }
  });

  it('adds the clock to wrong parameters', () => {
    const lines = verdictLines(
      verdict('wrongparams', 'active', { notes: ['clock_suspect'] }),
    );
    expect(lines).toHaveLength(2);
    expect(lines[1]).toContain('clock');
  });

  it('leaves the unknown cause out when the cause is known', () => {
    for (const note of ['uplink_down', 'dns_failed'] as const) {
      const lines = verdictLines(
        verdict('unreachable', 'active', { notes: [note] }),
      );
      expect(lines).toHaveLength(1);
      expect(lines[0]).not.toContain('cannot be told');
    }
  });

  it('tells a DNS server that is silent from a name that is not there', () => {
    const line = (...notes: Podkop.VerdictNote[]) =>
      verdictLines(verdict('unreachable', 'active', { notes }));
    expect(line('dns_failed')).toEqual([
      expect.stringContaining('The name in the link may be wrong'),
    ]);
    expect(line('dns_failed', 'dns_silent')).toEqual([
      expect.stringContaining('check the DNS servers (Settings → DNS)'),
    ]);
  });

  // the backend asks through the other servers too before it says so (0.8.29)
  it('names all that was asked before "no internet connection"', () => {
    const [line] = verdictLines(
      verdict('unreachable', 'active', { notes: ['uplink_down'] }),
    );
    expect(line).toContain('nor your other servers answer');
    expect(line).not.toContain('1.1.1.1');
  });

  it('never tells the English why of the backend', () => {
    const lines = verdictLines({
      ...verdict('limit', 'passive', { kb: 18 }),
      why: '3 flows cut, none larger',
    } as Podkop.Verdict);
    expect(lines.join(' ')).not.toContain('flows cut');
  });
});

describe('the other servers of the user, for a dropped hello', () => {
  const says = (
    notes: Podkop.VerdictNote[],
    others?: Parameters<typeof verdictLines>[1],
    source: 'active' | 'passive' = 'active',
  ) => verdictLines(verdict('hellodrop', source, { notes }), others).join(' ');
  const way = { tag: 'b', name: 'Germany' };

  it('sends to a check of them when none was known to work', () => {
    expect(says([], { count: 2 })).toContain('Check your other servers first');
  });

  it('names one that answers now', () => {
    const text = says([], { count: 2, way });
    expect(text).toContain('answers now: Germany');
    expect(text).not.toContain('Check your other servers first');
  });

  it('says nothing of them without others, after they were asked, or of what the traffic shows', () => {
    for (const text of [
      says([], { count: 0 }),
      says([]),
      says(['relay_silent'], { count: 2, way }),
      says([], { count: 2, way }, 'passive'),
    ])
      expect(text).not.toMatch(/other servers first|answers now/);
  });
});

describe('otherWay', () => {
  const tile = (code: string, latency: number) =>
    ({ code, displayName: `name of ${code}`, latency }) as Podkop.Outbound;
  const server = (
    hash: string,
    change: Partial<Podkop.ServerCure> = {},
  ): Podkop.ServerCure => ({ hash, via: '', ...change });

  it('is the fastest server that answers and is reached directly', () => {
    const servers = {
      a: server('1'),
      slow: server('2'),
      fast: server('3'),
      dead: server('4'),
      behind: server('5', { via: 'wan2' }),
      treated: server('6', { cure: { kind: 'detour', through: 'x' } }),
      // the same server in another source
      twin: server('1'),
    };
    const tiles = [
      tile('a', 5),
      tile('slow', 300),
      tile('fast', 90),
      tile('dead', 0),
      tile('behind', 10),
      tile('treated', 10),
      tile('twin', 10),
      tile('direct-out', 1),
    ];
    expect(otherWay('a', servers, tiles)).toEqual({
      tag: 'fast',
      name: 'name of fast',
    });
    expect(otherWay('a', { a: server('1') }, tiles)).toBeUndefined();
  });

  it('is none for a server that is itself the way of another', () => {
    const servers = {
      a: server('1'),
      b: server('2'),
      c: server('3', { cure: { kind: 'detour', through: 's', relay: 'a' } }),
    };
    expect(otherWay('a', servers, [tile('b', 90)])).toBeUndefined();
  });
});

describe('checkedAgo', () => {
  it('counts whole minutes', () => {
    expect(checkedAgo(0)).toBe('Checked just now');
    expect(checkedAgo(59.9)).toBe('Checked just now');
    expect(checkedAgo(60)).toBe('Checked 1 min ago');
    expect(checkedAgo(1799)).toBe('Checked 29 min ago');
  });
});

describe('forceDetectProblem', () => {
  it('has nothing to say of what was taken', () => {
    for (const state of ['started', 'queued', 'running', 'canceled'] as const) {
      expect(forceDetectProblem({ state })).toBeUndefined();
    }
  });

  it('says when to try again', () => {
    expect(forceDetectProblem({ state: 'throttled', retry_after: 170 })).toBe(
      'A check is not possible now: this address was checked recently or is waiting in the queue, or the queue is full. Try again in 170 s.',
    );
  });

  it('tells a server that is gone, a stopped backend and a failed call apart', () => {
    const texts = [
      forceDetectProblem({ state: 'unknown' }),
      forceDetectProblem({ state: 'not_running' }),
      forceDetectProblem(undefined),
    ];
    expect(new Set(texts).size).toBe(3);
    texts.forEach((text) => expect(text).toBeTruthy());
  });

  it('tells an account that may only read', () => {
    expect(forceDetectProblem({ state: 'denied' })).toBe(
      'Your account may view this page but may not start a check.',
    );
  });
});

describe('stopsChecks', () => {
  it('stops a batch on what the rest would get as well', () => {
    expect(stopsChecks({ state: 'denied' })).toBe(true);
    expect(stopsChecks({ state: 'not_running' })).toBe(true);
    expect(stopsChecks(undefined)).toBe(true);
  });

  it('goes on past what is of one server', () => {
    for (const state of ['throttled', 'unknown', 'started'] as const) {
      expect(stopsChecks({ state })).toBe(false);
    }
  });
});

describe('cureChoice', () => {
  const kinds = (
    via: string,
    block: Podkop.Block,
    notes: Podkop.VerdictNote[],
  ) =>
    cureChoice(verdict(block, 'active', { notes }), via).options.map(
      (o) => o.kind,
    );
  const enabled = (
    via: string,
    block: Podkop.Block,
    notes: Podkop.VerdictNote[],
  ) =>
    cureChoice(verdict(block, 'active', { notes }), via).options.map(
      (o) => o.enabled,
    );

  it.each<
    [Podkop.Block, 'passive' | 'active', Podkop.VerdictNote[], string, boolean]
  >([
    ['limit', 'active', [], '', true],
    ['limit', 'active', [], 'relay-nl', true],
    ['limit', 'active', ['no_mask'], '', false],
    ['limit', 'passive', [], '', false],
    ['freeze', 'active', ['cured'], '', false],
    ['freeze', 'active', ['hello_in_use'], '', true],
    ['freeze', 'active', ['stand_in'], '', true],
    ['freeze', 'active', [], '', true],
    ['none', 'active', [], '', false],
    ['unreachable', 'active', [], '', false],
    ['hellodrop', 'active', [], '', true],
    ['hellodrop', 'active', [], 'relay-nl', true],
    ['hellodrop', 'active', ['relay_silent'], '', false],
    ['hellodrop', 'active', ['cut_passes'], '', true],
    ['hellodrop', 'active', ['relay_silent', 'cut_passes'], '', true],
    ['hellodrop', 'active', ['cut_fails'], '', false],
    ['hellodrop', 'active', ['relay_silent', 'cut_fails'], '', false],
    ['hellodrop', 'active', ['cut_untested'], '', true],
    ['hellodrop', 'active', ['cut_on'], '', false],
    ['hellodrop', 'active', ['relay_silent', 'cut_untested'], '', false],
    ['hellodrop', 'passive', [], '', false],
    ['pathblock', 'active', [], '', false],
    ['wrongparams', 'active', [], '', false],
    ['unknown', 'active', ['inconclusive'], '', false],
  ])(
    '%s from %s with %j via "%s" shows %s',
    (block, source, notes, via, show) => {
      expect(cureChoice(verdict(block, source, { notes }), via).show).toBe(
        show,
      );
    },
  );

  it('hellodrop direct: hello_cut default, no mask field', () => {
    const c = cureChoice(verdict('hellodrop', 'active'), '');
    expect(c.options).toEqual([
      { kind: 'hello_cut', enabled: true, recommended: true },
    ]);
    expect(c.default).toBe('hello_cut');
    expect(c.mask).toBe(false);
  });

  // the backend leaves off what cuts the hello of a ShadowTLS server (plan wantsWholeHello)
  it('offers a ShadowTLS server nothing that cuts the hello', () => {
    const kinds = (block: Podkop.Block, other = false) =>
      cureChoice(verdict(block, 'active'), '', false, other, true).options.map(
        ({ kind }) => kind,
      );
    expect(takesWholeHello({ type: 'ShadowTLS' })).toBe(true);
    expect(takesWholeHello({ type: 'VLESS' })).toBe(false);
    expect(kinds('freeze')).toEqual([]);
    expect(kinds('hellodrop')).toEqual([]);
    expect(kinds('hellodrop', true)).toEqual(['detour']);
    // what leaves the hello as it is stays
    expect(kinds('limit')).toContain('spoof');
    const said = verdictLines(
      verdict('freeze', 'active', { notes: ['hello_in_use'] }),
      undefined,
      true,
    ).join(' ');
    expect(said).toContain('No treatment fits a ShadowTLS server');
  });

  it('hellodrop whose cut passed, relays silent or not: hello_cut recommended', () => {
    for (const notes of [
      ['cut_passes'],
      ['relay_silent', 'cut_passes'],
    ] as Podkop.VerdictNote[][]) {
      const c = cureChoice(verdict('hellodrop', 'active', { notes }), '');
      expect(c.options).toEqual([
        { kind: 'hello_cut', enabled: true, recommended: true },
      ]);
      expect(c.default).toBe('hello_cut');
    }
  });

  it('hellodrop through a relay or an interface: hello_cut greyed', () => {
    for (const viaInterface of [false, true]) {
      const c = cureChoice(
        verdict('hellodrop', 'active'),
        'wan2',
        viaInterface,
      );
      expect(c.options).toEqual([{ kind: 'hello_cut', enabled: false }]);
      expect(c.default).toBeUndefined();
      expect(cureHint(c.options[0])).toBe('only for a server reached directly');
    }
  });

  // the other servers were not known to work when the check ran (X3-4): one that answers now is offered
  it('hellodrop with another server that answers now: the way through it, untried, after the cut', () => {
    const options = (notes: Podkop.VerdictNote[], via = '', other = true) =>
      cureChoice(
        verdict('hellodrop', 'active', { notes }),
        via,
        false,
        other,
      ).options.map((option) => [option.kind, option.enabled]);
    expect(options([])).toEqual([
      ['hello_cut', true],
      ['detour', true],
    ]);
    const failed = cureChoice(
      verdict('hellodrop', 'active', { notes: ['cut_fails'] }),
      '',
      false,
      true,
    );
    expect(failed.options.map(({ kind }) => kind)).toEqual(['detour']);
    expect(options(['cut_on'])).toEqual([['detour', true]]);
    // nothing is recommended or chosen beforehand that nobody saw work
    expect(failed.default).toBeUndefined();
    expect(cureHint(failed.options[0])).toBe('not tried yet');
    // the check asked other servers in vain: it is the server
    expect(options(['relay_silent'])).toEqual([]);
    expect(options(['relay_silent', 'cut_passes'])).toEqual([
      ['hello_cut', true],
    ]);
    // one reached another way cannot take it
    expect(options([], 'wan2')).toEqual([['hello_cut', false]]);
  });

  it('limit direct: spoof default, mask on', () => {
    const c = cureChoice(verdict('limit', 'active'), '');
    expect(c.options).toEqual([
      { kind: 'spoof', enabled: true, recommended: true },
    ]);
    expect(c.default).toBe('spoof');
    expect(c.mask).toBe(true);
  });

  it('limit detour: spoof greyed, no default, no mask field', () => {
    const c = cureChoice(verdict('limit', 'active'), 'relay-nl');
    expect(c.options).toEqual([{ kind: 'spoof', enabled: false }]);
    expect(c.default).toBeUndefined();
    expect(c.mask).toBe(false);
  });

  it('freeze: the records split, for a server reached any way, and nothing for all the servers', () => {
    const noteSets: Podkop.VerdictNote[][] = [
      [],
      ['hello_in_use'],
      ['stand_in'],
    ];
    for (const notes of noteSets) {
      for (const via of ['', 'relay-nl']) {
        expect(kinds(via, 'freeze', notes)).toEqual(['record_fragment']);
        expect(enabled(via, 'freeze', notes)).toEqual([true]);
      }
    }
    const c = cureChoice(
      verdict('freeze', 'active', { notes: ['hello_in_use'] }),
      '',
    );
    expect(c.default).toBe('record_fragment');
    expect(c.options[0].recommended).toBe(true);
    expect(c.mask).toBe(false);
  });

  it('a server the report gives no via is direct (omitempty): its cures are enabled', () => {
    const limit = cureChoice(verdict('limit', 'active'), undefined);
    expect(limit.options).toEqual([
      { kind: 'spoof', enabled: true, recommended: true },
    ]);
    expect(limit.mask).toBe(true);
    const path = cureChoice(
      verdict('pathblock', 'active', { via: 'Relay' }),
      undefined,
    );
    expect(path.options).toEqual([
      { kind: 'detour', enabled: true, recommended: true },
    ]);
  });

  it('limit through an interface: spoof enabled with the mask field', () => {
    const c = cureChoice(verdict('limit', 'active'), 'wan2', true);
    expect(c.options).toEqual([
      { kind: 'spoof', enabled: true, recommended: true },
    ]);
    expect(c.mask).toBe(true);
  });

  it('pathblock with the server it answered through: connect through it, direct only', () => {
    const c = cureChoice(verdict('pathblock', 'active', { via: 'Relay' }), '');
    expect(c.options).toEqual([
      { kind: 'detour', enabled: true, recommended: true },
    ]);
    expect(c.default).toBe('detour');
    expect(c.mask).toBe(false);
    const viaRow = cureChoice(
      verdict('pathblock', 'active', { via: 'Relay' }),
      'relay-nl',
    );
    expect(viaRow.options).toEqual([{ kind: 'detour', enabled: false }]);
    expect(viaRow.default).toBeUndefined();
    expect(cureChoice(verdict('pathblock', 'active'), '').show).toBe(false);
    expect(cureLabel('detour', 'Relay')).toContain('Relay');
  });

  it('pathblock of a dropped hello whose cut passed: the cut first, connect through it second', () => {
    const notes: Podkop.VerdictNote[] = ['hello_drop', 'cut_passes'];
    const c = cureChoice(
      verdict('pathblock', 'active', { via: 'Relay', notes }),
      '',
    );
    expect(c.options).toEqual([
      { kind: 'hello_cut', enabled: true, recommended: true },
      { kind: 'detour', enabled: true },
    ]);
    expect(c.default).toBe('hello_cut');
    expect(c.mask).toBe(false);
    // through another source the cut does not act, and a detoured server cannot take a detour
    const viaRow = cureChoice(
      verdict('pathblock', 'active', { via: 'Relay', notes }),
      'relay-nl',
    );
    expect(viaRow.options).toEqual([{ kind: 'detour', enabled: false }]);
    // the cut failed, or the drop was not of the hello: connect through it, as before
    for (const other of [
      ['hello_drop', 'cut_fails'],
      ['hello_drop', 'cut_on'],
      ['hello_drop'],
      ['cut_passes'],
    ] as Podkop.VerdictNote[][]) {
      expect(
        cureChoice(
          verdict('pathblock', 'active', { via: 'Relay', notes: other }),
          '',
        ).options,
      ).toEqual([{ kind: 'detour', enabled: true, recommended: true }]);
    }
    // a cut that could not be tried stays a choice, after the relay that is known to work
    const untested = cureChoice(
      verdict('pathblock', 'active', {
        via: 'Relay',
        notes: ['hello_drop', 'cut_untested'],
      }),
      '',
    );
    expect(untested.options).toEqual([
      { kind: 'detour', enabled: true, recommended: true },
      { kind: 'hello_cut', enabled: true },
    ]);
    expect(untested.default).toBe('detour');
  });

  it('no cure UI for undefined, passive, or weak-active verdicts', () => {
    expect(cureChoice(undefined, '').show).toBe(false);
    expect(cureChoice(verdict('limit', 'passive'), '').show).toBe(false);
    expect(
      cureChoice(verdict('unknown', 'active', { notes: ['inconclusive'] }), '')
        .show,
    ).toBe(false);
  });

  it("the cross-trap is impossible: 'none' never an option, no freeze cure on limit, no spoof on freeze", () => {
    const blocks: Podkop.Block[] = ['limit', 'freeze'];
    const noteSets: Podkop.VerdictNote[][] = [
      [],
      ['hello_in_use'],
      ['stand_in'],
      ['cured'],
    ];
    for (const block of blocks) {
      for (const notes of noteSets) {
        for (const via of ['', 'relay-nl']) {
          const opts = cureChoice(
            verdict(block, 'active', { notes }),
            via,
          ).options;
          const ks = opts.map((o) => o.kind);
          expect(ks).not.toContain('none');
          if (block === 'limit') {
            expect(ks).not.toContain('record_fragment');
          }
          if (block === 'freeze') expect(ks).not.toContain('spoof');
        }
      }
    }
  });
});

describe('cureBadge', () => {
  it('spoof interpolates the sni with no leftover %s', () => {
    const text = cureBadge({ kind: 'spoof', sni: 'packagist.com' });
    expect(text).toContain('packagist.com');
    expect(text).not.toContain('%s');
  });
  it('record_fragment', () => {
    expect(cureBadge({ kind: 'record_fragment' })).toContain('record fragment');
  });
  it('hello_cut', () => {
    expect(cureBadge({ kind: 'hello_cut' })).toContain('hello cut');
  });
  it('detour names its source', () => {
    expect(cureBadge({ kind: 'detour', through: 'relay' })).toContain('relay');
  });
  it('detour names the server it goes through, before its source', () => {
    const text = cureBadge(
      { kind: 'detour', through: 'freebie', relay: 'freebie: DE Senko' },
      'freebie: EE Hostslim',
    );
    expect(text).toContain('DE Senko');
    expect(text).not.toContain('EE Hostslim');
  });
  it('detour is shown by a server of its source', () => {
    const servers = {
      Netherlands: { hash: 'h1', via: '', source: 'nl' },
      'Latvia via Netherlands': { hash: 'h2', via: 'nl', source: 'lv' },
    };
    expect(throughName('nl', servers)).toBe('Netherlands');
    expect(throughName('gone', servers)).toBe('gone');
    expect(
      cureBadge({ kind: 'detour', through: 'nl' }, throughName('nl', servers)),
    ).toContain('Netherlands');
  });
});

describe('a limit on a server without a TLS handshake over TCP', () => {
  const noMask = verdict('limit', 'active', { notes: ['no_mask'], kb: 16 });
  it('offers no treatment', () => {
    expect(cureChoice(noMask, '').show).toBe(false);
  });
  it('says why a disguise does not help, not that it may', () => {
    const text = verdictLines(noMask).join(' ');
    expect(text).toContain('16 KB');
    expect(text).toContain('cannot act');
    expect(text).not.toContain('may help; where');
  });
});

describe('setCureProblem', () => {
  it('ok is undefined; the five non-ok states are truthy and distinct', () => {
    expect(setCureProblem({ state: 'ok' })).toBeUndefined();
    const states = [
      'via_detour',
      'unknown',
      'invalid',
      'no_tls',
      'no_sni',
      'not_running',
      'denied',
    ] as const;
    const texts = states.map((state) => setCureProblem({ state }));
    expect(texts.every(Boolean)).toBe(true);
    expect(new Set(texts).size).toBe(7);
  });
  it('invalid tells of the mask only for a mask', () => {
    expect(setCureProblem({ state: 'invalid' }, 'spoof')).toContain('host');
    expect(setCureProblem({ state: 'invalid' }, 'detour')).not.toContain(
      'host',
    );
  });
});

describe('suggestMaskProblem', () => {
  it('found is undefined; the other states truthy and distinct', () => {
    expect(suggestMaskProblem({ state: 'found' })).toBeUndefined();
    const states = [
      'none',
      'canceled',
      'not_running',
      'denied',
      'running',
      'busy',
    ] as const;
    const texts = states.map((state) => suggestMaskProblem({ state }));
    expect(texts.every(Boolean)).toBe(true);
    expect(new Set(texts).size).toBe(6);
  });
});

describe('validMaskName', () => {
  it('takes host names of two labels or more', () => {
    for (const name of ['packagist.org', 'a.b.example', 'x-1.example.com']) {
      expect(validMaskName(name)).toBe(true);
    }
  });
  it('refuses what the backend refuses', () => {
    for (const name of [
      '',
      'org',
      'Packagist.org',
      '-a.org',
      'a-.org',
      'a..org',
      'a.org.',
      '192.0.2.1',
      '::1',
      'a b.org',
      "a'.org",
      'a'.repeat(64) + '.org',
    ]) {
      expect(validMaskName(name)).toBe(false);
    }
  });
});

describe('verdictLines of a hello drop and its cut', () => {
  it('tells what the cut came to, and that a cut that passed is no fault of the server', () => {
    const passes = verdictLines(
      verdict('hellodrop', 'active', {
        notes: ['relay_silent', 'cut_passes'],
        n: 2,
      }),
    );
    expect(passes.join(' ')).toContain('the hello gets through from here');
    expect(passes.join(' ')).not.toContain('fault of the server');
    expect(passes.join(' ')).toContain('TLS hello gets no answer');
    const fails = verdictLines(
      verdict('hellodrop', 'active', { notes: ['cut_fails'] }),
    );
    expect(fails.join(' ')).toContain('does not help');
    const on = verdictLines(
      verdict('hellodrop', 'active', { notes: ['cut_on'] }),
    );
    expect(on.join(' ')).toContain(
      'cut into small records already and gets no answer: cutting the hello does not help',
    );
    const untested = verdictLines(
      verdict('hellodrop', 'active', { notes: ['cut_untested'] }),
    );
    expect(untested.join(' ')).toContain('could not be tried');
    expect(untested.join(' ')).not.toContain('does not help');
    expect(
      verdictLines(verdict('hellodrop', 'active')).join(' '),
    ).not.toContain('Cut into small records');
  });

  it('a pathblock of a dropped hello says so, with the cut and the relay notice', () => {
    const lines = verdictLines(
      verdict('pathblock', 'active', {
        via: 'Relay',
        notes: ['hello_drop', 'cut_passes'],
      }),
    );
    expect(lines[0]).toContain('drops the hello on the way');
    expect(lines[1]).toContain('the hello gets through from here');
    expect(lines).toHaveLength(3);
    const plain = verdictLines(
      verdict('pathblock', 'active', { via: 'Relay' }),
    );
    expect(plain[0]).toContain('cuts the path');
    expect(plain).toHaveLength(2);
  });
});
