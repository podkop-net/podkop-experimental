import { Podkop } from '../../types';
import { sectionsNow } from './settingsNow';

// The rules, the sources and the rows of the rules of the file, each in the order of the
// file: the order of the rows of a rule is the order of its servers and fallbacks.
export async function getConfigModel(): Promise<Podkop.ConfigModel> {
  await uci.load('podkop');
  const all = sectionsNow();
  const ofType = <T>(type: string) =>
    all.filter((section) => section['.type'] === type) as unknown as T[];
  return {
    rules: ofType<Podkop.ConfigRule>('section'),
    sources: ofType<Podkop.ConfigSource>('source'),
    members: ofType<Podkop.ConfigMember>('member'),
  };
}
