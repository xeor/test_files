/* amr_encode nb|wb < s16le mono PCM (8 kHz for nb, 16 kHz for wb) > .amr/.awb (RFC 4867 storage format)
   NB at 12.2 kbit/s (MR122), WB at 23.85 kbit/s (mode 8). Debian's ffmpeg has no AMR encoders. */
#include <opencore-amrnb/interf_enc.h>
#include <stdio.h>
#include <string.h>
#include <vo-amrwbenc/enc_if.h>

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "nb") != 0 && strcmp(argv[1], "wb") != 0)) {
        fputs("usage: amr_encode nb|wb < pcm > out\n", stderr);
        return 2;
    }
    int wb = strcmp(argv[1], "wb") == 0;
    size_t frame = wb ? 320 : 160;
    short pcm[320];
    unsigned char out[64];
    void *encoder = wb ? E_IF_init() : Encoder_Interface_init(0);
    if (encoder == NULL) {
        fputs("amr_encode: encoder init failed\n", stderr);
        return 1;
    }
    fputs(wb ? "#!AMR-WB\n" : "#!AMR\n", stdout);
    size_t read;
    while ((read = fread(pcm, sizeof(short), frame, stdin)) > 0) {
        if (read < frame) {
            memset(pcm + read, 0, (frame - read) * sizeof(short));
        }
        int bytes = wb ? E_IF_encode(encoder, 8, pcm, out, 0) : Encoder_Interface_Encode(encoder, MR122, pcm, out, 0);
        if (bytes <= 0) {
            fprintf(stderr, "amr_encode: frame encode returned %d\n", bytes);
            return 1;
        }
        fwrite(out, 1, (size_t)bytes, stdout);
    }
    if (wb) {
        E_IF_exit(encoder);
    } else {
        Encoder_Interface_exit(encoder);
    }
    return 0;
}
