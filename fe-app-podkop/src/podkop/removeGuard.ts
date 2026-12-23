import { createPressGuard } from './tabs/dashboard/helpers/pressGuard';

// How long after a removal the Delete buttons of a list do nothing. The list moves under the finger: the
// next row takes the place of the one removed, and the bar "Changes saved but not applied", which comes
// with the first change, pushes the row above there. The second press of an impatient user deleted that
// rule or source without a question.
export const REMOVE_GUARD_MS = 1000;

// guardRemoval wraps the removal of a row of a list (handleRemove of LuCI's tables, whose last argument is
// the press): one runs at a time, and none begins with a press made before the list was drawn again or
// within a second after it.
export function guardRemoval<Args extends unknown[]>(
  remove: (...args: Args) => unknown,
) {
  const guard = createPressGuard(REMOVE_GUARD_MS);
  let removing = false;
  return async function (this: unknown, ...args: Args): Promise<unknown> {
    if (removing || guard.early(args[args.length - 1] as Event | undefined))
      return undefined;
    removing = true;
    try {
      return await remove.apply(this, args);
    } finally {
      removing = false;
      guard.arm();
    }
  };
}
