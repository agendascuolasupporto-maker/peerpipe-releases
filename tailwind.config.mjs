/** @type {import('tailwindcss').Config} */
export default {
  content: ['./src/**/*.{astro,html,js,jsx,md,mdx,svelte,ts,tsx,vue}'],
  theme: {
    colors: {
      transparent: 'transparent',
      current: 'currentColor',
      bg: 'var(--color-bg)',
      surface: 'var(--color-surface)',
      border: 'var(--color-border)',
      'border-input': 'var(--color-border-input)',
      text: 'var(--color-text)',
      'text-muted': 'var(--color-text-muted)',
      accent: 'var(--color-accent)',
      'on-accent': 'var(--color-on-accent)',
      danger: 'var(--color-danger)',
      success: 'var(--color-success)',
    },
    spacing: {
      0: 'var(--space-0)',
      1: 'var(--space-1)',
      2: 'var(--space-2)',
      3: 'var(--space-3)',
      4: 'var(--space-4)',
      6: 'var(--space-6)',
      8: 'var(--space-8)',
      12: 'var(--space-12)',
      16: 'var(--space-16)',
    },
    borderRadius: {
      none: '0px',
      sm: 'var(--radius-sm)',
      md: 'var(--radius-md)',
      lg: 'var(--radius-lg)',
      pill: 'var(--radius-pill)',
    },
    fontFamily: {
      sans: ['"Space Grotesk"', 'system-ui', 'sans-serif'],
      mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
    },
    boxShadow: {
      none: 'none',
      card: 'var(--shadow-card)',
      pop: 'var(--shadow-pop)',
    },
    transitionDuration: {
      fast: 'var(--motion-fast)',
      base: 'var(--motion-base)',
    },
    transitionTimingFunction: {
      standard: 'var(--motion-ease)',
    },
    extend: {},
  },
  plugins: [],
};
