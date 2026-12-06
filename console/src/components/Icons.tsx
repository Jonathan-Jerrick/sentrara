/** Inline SVG on one 24x24 grid, stroked, sized by the caller.
 *
 * Not an icon font and never emoji. Emoji render as a different picture on
 * every operating system and turn to mush below about 18px.
 */

type Props = { size?: number; className?: string }

const draw = (size: number, className?: string) => ({
  width: size,
  height: size,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.7,
  strokeLinecap: 'round' as const,
  strokeLinejoin: 'round' as const,
  className,
  'aria-hidden': true,
  focusable: false as const,
})

export const IconActivity = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M3 12h4l3 8 4-16 3 8h4" />
  </svg>
)

export const IconRows = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M3 5h18M3 12h18M3 19h18" />
  </svg>
)

export const IconShield = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
  </svg>
)

export const IconPlug = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M9 2v6M15 2v6M6 8h12v3a6 6 0 0 1-12 0V8zM12 17v5" />
  </svg>
)

export const IconLink = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7" />
    <path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7" />
  </svg>
)

export const IconCheck = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M20 6 9 17l-5-5" />
  </svg>
)

export const IconAlert = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M12 9v4M12 17h.01" />
    <path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" />
  </svg>
)

export const IconBan = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="12" cy="12" r="9" />
    <path d="m5.6 5.6 12.8 12.8" />
  </svg>
)

export const IconCopy = ({ size = 15, className }: Props) => (
  <svg {...draw(size, className)}>
    <rect x="9" y="9" width="12" height="12" rx="2" />
    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
  </svg>
)

export const IconLeft = ({ size = 16, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M19 12H5M12 19l-7-7 7-7" />
  </svg>
)

export const IconRight = ({ size = 16, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M5 12h14M12 5l7 7-7 7" />
  </svg>
)

export const IconChevron = ({ size = 14, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="m9 18 6-6-6-6" />
  </svg>
)

export const IconPlus = ({ size = 16, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M12 5v14M5 12h14" />
  </svg>
)

export const IconTrash = ({ size = 15, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
  </svg>
)

export const IconSun = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M6.3 17.7l-1.4 1.4M19.1 4.9l-1.4 1.4" />
  </svg>
)

export const IconMoon = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
  </svg>
)

export const IconExit = ({ size = 16, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" />
  </svg>
)

export const IconSearch = ({ size = 16, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="11" cy="11" r="7" />
    <path d="m20 20-3.5-3.5" />
  </svg>
)

export const IconMenu = ({ size = 18, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M3 6h18M3 12h18M3 18h18" />
  </svg>
)

export const IconClose = ({ size = 18, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M18 6 6 18M6 6l12 12" />
  </svg>
)

export const IconRefresh = ({ size = 15, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6" />
  </svg>
)

export const IconEye = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7z" />
    <circle cx="12" cy="12" r="3" />
  </svg>
)

export const IconMark = ({ size = 16, className }: Props) => (
  <svg {...draw(size, className)} strokeWidth={2}>
    <path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z" />
  </svg>
)

export const IconCog = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="12" cy="12" r="3" />
    <path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1 7 17M17 7l2.1-2.1" />
  </svg>
)

export const IconGrid = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
    <rect x="13.5" y="3.5" width="7" height="7" rx="1.5" />
    <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
    <rect x="13.5" y="13.5" width="7" height="7" rx="1.5" />
  </svg>
)

export const IconUsers = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="9" cy="8" r="3.5" />
    <path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5" />
    <path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.8c1.8.7 3 2.4 3.5 5.2" />
  </svg>
)

export const IconList = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M9 6h11M9 12h11M9 18h11" />
    <path d="M4 6h.01M4 12h.01M4 18h.01" />
  </svg>
)

export const IconKey = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="8" cy="15" r="4" />
    <path d="m11 12 9-9M16 7l3 3M14 9l2 2" />
  </svg>
)

export const IconFlask = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M9 3h6M10 3v6l-5.5 9.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3" />
    <path d="M7.5 15h9" />
  </svg>
)

export const IconInbox = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M3 13l2.5-8h13L21 13v6H3z" />
    <path d="M3 13h5l1.5 2.5h5L16 13h5" />
  </svg>
)

export const IconPerson = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="12" cy="8" r="4" />
    <path d="M4.5 21c.9-4 3.8-6.2 7.5-6.2s6.6 2.2 7.5 6.2" />
  </svg>
)

export const IconLock = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <rect x="5" y="11" width="14" height="10" rx="2" />
    <path d="M8 11V7a4 4 0 0 1 8 0v4" />
  </svg>
)

export const IconBell = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15L6 16Z" />
    <path d="M10 20a2 2 0 0 0 4 0" />
  </svg>
)

export const IconFile = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z" />
    <path d="M14 3v5h5M9 13h6M9 17h4" />
  </svg>
)

export const IconSend = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M21 3 10 14M21 3l-7 18-4-7-7-4 18-7Z" />
  </svg>
)

export const IconCoins = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <ellipse cx="9" cy="7" rx="6" ry="3" />
    <path d="M3 7v5c0 1.7 2.7 3 6 3s6-1.3 6-3V7M15 10.2c3.4.3 6 1.6 6 3.3 0 1.9-3.1 3.5-7 3.5-2.1 0-4-.5-5.3-1.2M21 13.5v4c0 1.9-3.1 3.5-7 3.5-2.6 0-4.8-.7-6-1.7" />
  </svg>
)

export const IconGauge = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <path d="M4 17a8 8 0 1 1 16 0" />
    <path d="m12 17 4-6" />
    <circle cx="12" cy="17" r="1.2" />
  </svg>
)

export const IconHelp = ({ size = 17, className }: Props) => (
  <svg {...draw(size, className)}>
    <circle cx="12" cy="12" r="9" />
    <path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.5V14M12 17.2v.1" />
  </svg>
)
