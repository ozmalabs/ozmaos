/* Trusted guest-only GBM/EGL smoke benchmark. */
#include <EGL/egl.h>
#include <EGL/eglext.h>
#define GL_GLEXT_PROTOTYPES
#include <GL/gl.h>
#include <fcntl.h>
#include <gbm.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
  int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
  if (fd < 0 || getuid() != 65534) return 1;
  struct gbm_device *gbm = gbm_create_device(fd);
  if (!gbm) return 2;
  EGLDisplay d = eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, gbm, NULL);
  if (!eglInitialize(d, NULL, NULL) || !eglBindAPI(EGL_OPENGL_API)) return 3;
  EGLContext ctx = eglCreateContext(d, EGL_NO_CONFIG_KHR, EGL_NO_CONTEXT, NULL);
  if (!ctx || !eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, ctx)) return 4;
  const char *renderer = (const char *)glGetString(GL_RENDERER);
  printf("guest-renderer: %s\n", renderer ? renderer : "absent");
  if (!renderer || !strstr(renderer, "virgl") || strstr(renderer, "llvmpipe") ||
      strstr(renderer, "softpipe")) return 5;
  GLuint fb, color;
  glGenFramebuffers(1, &fb);
  glBindFramebuffer(GL_FRAMEBUFFER, fb);
  glGenRenderbuffers(1, &color);
  glBindRenderbuffer(GL_RENDERBUFFER, color);
  glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, 256, 256);
  glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, color);
  if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) return 6;
  struct timespec start, end;
  clock_gettime(CLOCK_MONOTONIC, &start);
  for (int i = 0; i < 100; i++) {
    unsigned char pixel[4] = {0};
    glClearColor(i & 1, !(i & 1), 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glReadPixels(i, i, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, pixel);
    if (glGetError() || pixel[0] != 255 * (i & 1) || pixel[1] != 255 * !(i & 1) ||
        pixel[2] || pixel[3] != 255) return 7;
  }
  clock_gettime(CLOCK_MONOTONIC, &end);
  if (argc == 2 && !strcmp(argv[1], "--wayland-frame")) {
    unsigned char frame[128 * 128 * 4];
    glEnable(GL_SCISSOR_TEST);
    glScissor(64, 0, 64, 128);
    glClearColor(0, 1, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glReadPixels(0, 0, 128, 128, GL_BGRA, GL_UNSIGNED_BYTE, frame);
    if (glGetError()) return 8;
    FILE *out = fopen("/tmp/virgl-frame", "wbx");
    if (!out || fwrite(frame, 1, sizeof frame, out) != sizeof frame || fclose(out)) return 9;
  }
  printf("virgl-100-ns: %lld\n", (end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec);
  return 0;
}
