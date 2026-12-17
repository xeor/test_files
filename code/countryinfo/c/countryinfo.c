/* Reads data/countryinfo.csv: country,population,data_age,languages(;-separated) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[64];
    long long population;
    char languages[256];
} country;

static int by_population_desc(const void *a, const void *b) {
    long long pa = ((const country *)a)->population, pb = ((const country *)b)->population;
    return (pa < pb) - (pa > pb);
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "data/countryinfo.csv";
    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror(path);
        return 1;
    }

    country rows[64];
    size_t count = 0;
    char line[512];
    fgets(line, sizeof line, fp); /* header */
    while (count < 64 && fgets(line, sizeof line, fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *name = strtok(line, ","), *population = strtok(NULL, ","), *data_age = strtok(NULL, ","), *languages = strtok(NULL, ",");
        if (!name || !population || !data_age || !languages) continue;
        country *c = &rows[count++];
        snprintf(c->name, sizeof c->name, "%s", name);
        c->population = atoll(population);
        c->languages[0] = '\0';
        for (char *lang = strtok(languages, ";"); lang; lang = strtok(NULL, ";")) {
            if (c->languages[0]) strncat(c->languages, ", ", sizeof c->languages - strlen(c->languages) - 1);
            strncat(c->languages, lang, sizeof c->languages - strlen(c->languages) - 1);
        }
    }
    fclose(fp);

    qsort(rows, count, sizeof *rows, by_population_desc);
    long long total = 0;
    for (size_t i = 0; i < count; i++) {
        total += rows[i].population;
        printf("%-10s %12lld  %s\n", rows[i].name, rows[i].population, rows[i].languages);
    }
    printf("%-10s %12lld\n", "total", total);
    return 0;
}
