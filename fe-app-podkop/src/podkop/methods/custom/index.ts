import { getConfigSections } from './getConfigSections';
import { getConfigModel } from './getConfigModel';
import { getDashboardSections, getUsedTags } from './getDashboardSections';
import { getClashApiSecret } from './getClashApiSecret';
import { getSingBoxFeatures } from './getSingBoxFeatures';
import { getCommunityLists } from './getCommunityLists';
import { forceDetect, getVerdicts } from './getVerdicts';
import { getBitTorrent, resetBitTorrent } from './getBitTorrent';
import { getRules } from './getRules';
import { getStats } from './getStats';
import { clearCure, dropStaleCures, setCure, suggestMask } from './cures';

export const CustomPodkopMethods = {
  getConfigSections,
  getConfigModel,
  getDashboardSections,
  getUsedTags,
  getClashApiSecret,
  getSingBoxFeatures,
  getCommunityLists,
  getBitTorrent,
  resetBitTorrent,
  getRules,
  getStats,
  getVerdicts,
  forceDetect,
  setCure,
  clearCure,
  dropStaleCures,
  suggestMask,
};
