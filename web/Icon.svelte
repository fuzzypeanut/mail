<script lang="ts" module>
  // Original 24px stroke icons drawn for FuzzyPeanut Mail.
  export const paths = {
    inbox: 'M3 13h5l1.5 2.5h5L16 13h5M5 5h14l2 8v6H3v-6z',
    send: 'M4 12 20 4l-4 16-4-7zM12 13l8-9',
    draft: 'M5 4h9l5 5v11H5zM14 4v5h5M8 14h8M8 17h5',
    archive: 'M3 5h18v4H3zM5 9v10h14V9M10 13h4',
    trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6',
    junk: 'M12 3 3 19h18zM12 10v4M12 17v.5',
    folder: 'M3 6h6l2 2h10v11H3z',
    star: 'm12 3 2.8 5.8 6.2.9-4.5 4.4 1 6.3-5.5-3-5.5 3 1-6.3L3 9.7l6.2-.9z',
    clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2',
    clip: 'm20 11-8 8a5 5 0 0 1-7-7l8-8a3.3 3.3 0 0 1 5 5l-8 8a1.7 1.7 0 0 1-2.5-2.5l7-7',
    reply: 'M10 7 4 12l6 5M4 12h10a6 6 0 0 1 6 6',
    replyAll: 'M12 7l-6 5 6 5M8 7l-6 5 6 5M6 12h8a6 6 0 0 1 6 6',
    forward: 'M14 7l6 5-6 5M20 12H10a6 6 0 0 0-6 6',
    refresh: 'M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16m0 4v-4h-4',
    search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zm5-2 5 5',
    plus: 'M12 5v14M5 12h14',
    pen: 'M4 20h4L19 9l-4-4L4 16zM13 7l4 4',
    more: 'M5 12h.01M12 12h.01M19 12h.01',
    back: 'M15 5l-7 7 7 7',
    menu: 'M4 7h16M4 12h16M4 17h16',
    mail: 'M3 5h18v14H3zM3 6l9 7 9-7',
    open: 'M3 10l9-6 9 6v10H3zM3 10l9 6 9-6',
    check: 'M5 12l5 5 9-10',
    close: 'M6 6l12 12M18 6 6 18',
    settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19 12l2-1-1-3-2 .3-1.5-1.5L17 5l-3-1-1 2h-2L10 4 7 5l.5 2.3L6 8.8 4 8.5l-1 3 2 1v1l-2 1 1 3 2-.3 1.5 1.5L7 19l3 1 1-2h2l1 2 3-1-.5-2.3 1.5-1.5 2 .3 1-3-2-1z',
    move: 'M3 6h6l2 2h10v11H3zM10 14h6m-2-2 2 2-2 2',
    alert: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 8v5M12 16v.5',
    download: 'M12 4v11m-5-5 5 5 5-5M5 20h14',
    calendar: 'M4 6h16v14H4zM4 10h16M8 3v4M16 3v4',
    label: 'M3 12V4h8l10 10-8 8z M7.5 8.5h.01',
    image: 'M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15 9h.01',
    user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',
    bold: 'M7 5h6a3.5 3.5 0 0 1 0 7H7zm0 7h7a3.5 3.5 0 0 1 0 7H7z',
    italic: 'M10 5h8M6 19h8M14 5l-4 14',
    underline: 'M7 4v7a5 5 0 0 0 10 0V4M5 20h14',
    strike: 'M5 12h14M16 7a4 3 0 0 0-8 0c0 4 8 2 8 6a4 3 0 0 1-8 0',
    bullets: 'M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01',
    numbers: 'M10 6h10M10 12h10M10 18h10M4 5l1-1v4M3.5 14h2l-2 3h2',
    quote: 'M6 10h4v6H5v-3l1-3zm8 0h4v6h-5v-3l1-3z',
    link: 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1',
    table: 'M4 5h16v14H4zM4 10h16M4 14.5h16M10 5v14',
    clear: 'M6 5h12M12 5l-3 14M4 20 20 4',
    undo: 'M9 14 4 9l5-5M4 9h11a5 5 0 0 1 0 10h-3',
    keyboard: 'M3 6h18v12H3zM7 10h.01M11 10h.01M15 10h.01M7 14h10',
  } as const
  export type IconName = keyof typeof paths
</script>

<script lang="ts">
  let {name, size = 18, label}: {name: IconName; size?: number; label?: string} = $props()
</script>

<svg class="mail-icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
  stroke-linecap="round" stroke-linejoin="round" role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : 'true'}>
  <path d={paths[name]} />
</svg>
