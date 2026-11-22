/** Tailwind CLI — تولید CSS نهایی برای Netmonix */
module.exports = {
  content: ['./app/templates/**/*.html', './app/static/js/**/*.js'],
  theme: {
    extend: {
      colors: {
        bg0: '#070b14',
        bg1: '#0b1220',
        panel: '#0f1729',
        panel2: '#131c31',
        line: 'rgba(148,163,184,.12)',
        accent: '#22d3ee',
        accent2: '#818cf8',
        ok: '#34d399',
        bad: '#fb7185',
        warn: '#fbbf24',
        muted: '#64748b',
      },
      fontFamily: {
        sans: ['Vazirmatn', 'system-ui', 'sans-serif'],
      },
      boxShadow: {
        glow: '0 0 24px rgba(34,211,238,.08), 0 0 0 1px rgba(148,163,184,.06)',
        card: '0 10px 30px rgba(0,0,0,.35)',
      },
      animation: {
        pulseSoft: 'pulseSoft 2.2s cubic-bezier(.4,0,.6,1) infinite',
      },
      keyframes: {
        pulseSoft: {
          '0%,100%': { opacity: '1' },
          '50%': { opacity: '.45' },
        },
      },
    },
  },
  plugins: [],
};
