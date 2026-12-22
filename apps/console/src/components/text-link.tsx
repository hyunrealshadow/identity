import { createLink } from '@tanstack/react-router'
import { Link } from '@unrealshadow/ui-kit/components/link'

/**
 * The kit's `Link`, going to a Console route. All text that leads to another
 * page is one, so its colour alone tells what can be opened; `variant="inline"`
 * within a sentence.
 */
export const TextLink = createLink(Link)
