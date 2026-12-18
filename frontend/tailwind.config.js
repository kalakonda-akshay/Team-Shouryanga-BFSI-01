/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono Variable"', '"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      colors: {
        // Saffron Bank brand palette
        navy: { 950: '#0B1324', 900: '#10182B', 800: '#18223A', 700: '#222E49' },
        saffron: { 300: '#F5C46B', 400: '#EFA93A', 500: '#E89516', 600: '#CF820F', 700: '#A8680B' },
        // Neutrals re-pointed at the brand greys so every existing view inherits them
        slate: {
          50: '#F7F8FA', 100: '#EFF1F5', 200: '#E3E7ED', 300: '#CCD3DD',
          400: '#98A2B3', 500: '#687386', 600: '#4F5A6D', 700: '#3A4457', 800: '#232C3D', 900: '#10182B',
        },
      },
      borderRadius: { DEFAULT: '3px', sm: '2px', md: '3px', lg: '4px', xl: '6px' },
      boxShadow: { card: 'none', pop: '0 8px 24px -6px rgba(11,19,36,0.28)' },
      keyframes: {
        'fade-up': { from: { opacity: 0, transform: 'translateY(4px)' }, to: { opacity: 1, transform: 'none' } },
        'toast-in': { from: { opacity: 0, transform: 'translateX(8px)' }, to: { opacity: 1, transform: 'none' } },
      },
      animation: { 'fade-up': 'fade-up .18s ease-out both', 'toast-in': 'toast-in .18s ease-out both' },
    },
  },
  plugins: [],
}
