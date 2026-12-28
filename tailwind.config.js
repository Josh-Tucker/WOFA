module.exports = {
  content: ['./templates/**/*.html', './static/*.js', '!./static/alpine.min.js'],
  plugins: [require('daisyui')],
  daisyui: {
    themes: ['business', 'cupcake'],
    logs: false,
  },
};
