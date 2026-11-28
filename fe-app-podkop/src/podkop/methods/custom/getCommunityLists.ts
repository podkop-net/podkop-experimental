import { PodkopShellMethods } from '../shell';
import { Podkop } from '../../types';

// The community lists the backend offers (community_lists); null when it does not answer: the page
// offers the lists it knows then (communityListOptions)
export async function getCommunityLists(): Promise<Podkop.CommunityLists | null> {
  const { data, success } = await PodkopShellMethods.getCommunityLists();

  return success &&
    data &&
    typeof data === 'object' &&
    Array.isArray(data.lists)
    ? data
    : null;
}
