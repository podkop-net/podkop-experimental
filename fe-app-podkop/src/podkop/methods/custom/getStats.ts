import { Podkop } from '../../types';

let backendStats: (() => Promise<Podkop.Stats | number>) | undefined;

// getStats asks the running backend for its traffic, connections and memory (the method stats of its
// object on ubus); undefined when it does not run or did not answer.
export async function getStats(): Promise<Podkop.Stats | undefined> {
  backendStats ??= rpc.declare<Podkop.Stats | number>({
    object: 'podkop',
    method: 'stats',
    nobatch: true,
  });
  try {
    const reply = await backendStats();
    return typeof reply === 'object' && reply !== null ? reply : undefined;
  } catch {
    // no object podkop: the backend does not run
    return undefined;
  }
}
