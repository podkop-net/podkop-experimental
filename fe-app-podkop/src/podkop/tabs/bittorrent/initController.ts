import { CustomPodkopMethods } from '../../methods';
import { store, type StoreType } from '../../services';
import { createTabController } from '../tabController';
import { renderBitTorrent } from './renderBitTorrent';

// The statistics come from the method bittorrent of the backend, which reads the router's counters of
// the connections every 5 s (btstats.PollEvery): asked as often, while the tab is open and seen.
const BITTORRENT_MS = 5000;
let timer: ReturnType<typeof setInterval> | undefined;
let mounted = false;

async function fetchBitTorrent() {
  if (document.hidden) return;
  const data = await CustomPodkopMethods.getBitTorrent();
  if (!mounted) return;
  store.set({ bitTorrentWidget: { loading: false, failed: !data, data } });
}

async function countAgain() {
  const data = await CustomPodkopMethods.resetBitTorrent();
  // (a backend before the method: the button does nothing)
  if (!mounted || !data) return;
  store.set({ bitTorrentWidget: { loading: false, failed: false, data } });
}

function draw() {
  document
    .getElementById('podkop-bittorrent')
    ?.replaceChildren(
      renderBitTorrent(store.get().bitTorrentWidget, countAgain),
    );
}

function onStoreUpdate(
  _next: StoreType,
  _prev: StoreType,
  diff: Partial<StoreType>,
) {
  if (diff.bitTorrentWidget) draw();
}

function onPageMount() {
  onPageUnmount();
  mounted = true;
  store.subscribe(onStoreUpdate);
  fetchBitTorrent();
  timer = setInterval(fetchBitTorrent, BITTORRENT_MS);
}

function onPageUnmount() {
  mounted = false;
  clearInterval(timer);
  store.unsubscribe(onStoreUpdate);
  store.reset(['bitTorrentWidget']);
}

export const initController = createTabController({
  name: 'bittorrent',
  element: 'podkop-bittorrent',
  mounted: () => mounted,
  mount: onPageMount,
  unmount: onPageUnmount,
});
