import type { Podkop } from '../../types';

type Call = () => Promise<Podkop.BitTorrentReport | number>;

let backendBitTorrent: Call | undefined;
let backendBitTorrentReset: Call | undefined;

// answerOf is the report a method answered; undefined when podkop does not run or is of a version
// before the method
async function answerOf(
  call: Call,
): Promise<Podkop.BitTorrentReport | undefined> {
  try {
    const reply = await call();
    return typeof reply === 'object' && reply !== null ? reply : undefined;
  } catch {
    return undefined;
  }
}

// getBitTorrent is what the BitTorrent traffic of the LAN came to
export function getBitTorrent() {
  backendBitTorrent ??= rpc.declare<Podkop.BitTorrentReport | number>({
    object: 'podkop',
    method: 'bittorrent',
    nobatch: true,
  });
  return answerOf(backendBitTorrent);
}

// resetBitTorrent starts the statistics again and answers them
export function resetBitTorrent() {
  backendBitTorrentReset ??= rpc.declare<Podkop.BitTorrentReport | number>({
    object: 'podkop',
    method: 'bittorrent_reset',
    nobatch: true,
  });
  return answerOf(backendBitTorrentReset);
}
