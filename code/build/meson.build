# meson setup out/meson && meson compile -C out/meson && meson test -C out/meson
project('greet', 'c', version: '1.0.0', meson_version: '>=1.3', default_options: ['c_std=c11', 'warning_level=2'])

inc = include_directories('include')
libgreet = library('greet', 'src/greet.c', include_directories: inc, c_args: ['-DGREET_VERSION="@0@"'.format(meson.project_version())],
  install: true)
greet_cli = executable('greet', 'src/main.c', include_directories: inc, link_with: libgreet, install: true)
test('greet runs', greet_cli, args: ['meson'])

if get_option('docs')
  message('docs are not built in this example')
endif
