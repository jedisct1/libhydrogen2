#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

static SemaphoreHandle_t hydro_internal_rng_mutex;
static StaticSemaphore_t hydro_internal_rng_mutex_storage;
static portMUX_TYPE      hydro_internal_rng_mutex_guard = portMUX_INITIALIZER_UNLOCKED;

/* FreeRTOS can't initialize a mutex statically, and _lock_acquire() allocates memory. */
static void
hydro_internal_rng_lock(void)
{
    taskENTER_CRITICAL(&hydro_internal_rng_mutex_guard);
    if (hydro_internal_rng_mutex == NULL) {
        hydro_internal_rng_mutex = xSemaphoreCreateMutexStatic(&hydro_internal_rng_mutex_storage);
    }
    taskEXIT_CRITICAL(&hydro_internal_rng_mutex_guard);
    if (xSemaphoreTake(hydro_internal_rng_mutex, portMAX_DELAY) != pdTRUE) {
        hydro_internal_abort();
    }
}

static void
hydro_internal_rng_unlock(void)
{
    (void) xSemaphoreGive(hydro_internal_rng_mutex);
}
