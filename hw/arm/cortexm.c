/*
 *
 * Copyright (c) 2022 Felipe Balbi <balbi@kernel.org>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/visitor.h"
#include "hw/boards.h"
#include "hw/qdev-properties.h"
#include "hw/qdev-clock.h"
#include "qemu/error-report.h"
#include "hw/arm/cortexm.h"
#include "hw/arm/boot.h"
#include "qemu/units.h"
#include "hw/misc/unimp.h"
#include "system/address-spaces.h"

#define TYPE_CORTEXM_MACHINE MACHINE_TYPE_NAME("cortexm")
OBJECT_DECLARE_SIMPLE_TYPE(CortexMMachineState, CORTEXM_MACHINE)

struct CortexMMachineState {
    MachineState parent_obj;
    uint32_t sysclk_hz;
    uint32_t num_irq;
    bool initialized;
};

/* These settings describe fixed hardware and apply before board creation. */
static void cortexm_visit_setting(Object *obj, Visitor *v, const char *id,
                                  uint32_t *field, uint32_t min, uint32_t max,
                                  Error **errp)
{
    uint32_t value = *field;

    if (!visit_type_uint32(v, id, &value, errp) || !visit_is_input(v)) {
        return;
    }
    if (CORTEXM_MACHINE(obj)->initialized) {
        error_setg(errp, "%s cannot be changed after board initialization", id);
        return;
    }
    if (value < min || value > max) {
        error_setg(errp, "%s must be between %u and %u", id, min, max);
        return;
    }
    *field = value;
}

static void cortexm_sysclk_hz(Object *obj, Visitor *v, const char *name,
                              void *opaque, Error **errp)
{
    /* The HCLK/8 reference period must fit QEMU's 32.32-ns clock. */
    cortexm_visit_setting(obj, v, name, &CORTEXM_MACHINE(obj)->sysclk_hz,
                          2, UINT32_MAX, errp);
}

static void cortexm_num_irq(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    cortexm_visit_setting(obj, v, name, &CORTEXM_MACHINE(obj)->num_irq,
                          1, 240, errp);
}

static void cortexm_init(MachineState *machine)
{
    DeviceState *dev;
    CortexMMachineState *cms = CORTEXM_MACHINE(machine);
	// MachineClass *mc = MACHINE_GET_CLASS(machine);
    MachineState *ms = MACHINE(machine);
    Clock *sysclk;
    /* This clock doesn't need migration because it is fixed-frequency */
    sysclk = clock_new(OBJECT(machine), "SYSCLK");
    clock_set_hz(sysclk, cms->sysclk_hz);
    cms->initialized = true;

	// const char *cpu_type = mc->default_cpu_type;
	printf("Current CPU type: %s\n", ms->cpu_type ? ms->cpu_type : "<unset>");


    dev = qdev_new(TYPE_CORTEXM_SOC);
    object_property_add_child(OBJECT(machine), "soc", OBJECT(dev));
    qdev_connect_clock_in(dev, "sysclk", sysclk);
    qdev_prop_set_uint32(DEVICE(&CORTEXM_SOC(dev)->armv7m), "num-irq",
                         cms->num_irq);


    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);

		if (!machine->ram) {
    	    if (!machine->ram_size) {
	            machine->ram_size = 512 * KiB;
    	    }

	        error_report("No memdev provided. Use -machine memdev=...");
	        exit(1);
	    }

		memory_region_add_subregion(get_system_memory(), object_property_get_uint(OBJECT(dev), "ram_baseaddr0", &error_fatal), machine->ram);

    armv7m_load_kernel(CORTEXM_SOC(dev)->armv7m.cpu,
                       machine->kernel_filename,
                       0, FLASH_SIZE);
}

static void cortexm_machine_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);
    ObjectProperty *prop;
    static const char * const valid_cpu_types[] = {
		ARM_CPU_TYPE_NAME("cortex-m0"),
		ARM_CPU_TYPE_NAME("cortex-m3"),
        ARM_CPU_TYPE_NAME("cortex-m4"),
		ARM_CPU_TYPE_NAME("cortex-m7"),
		ARM_CPU_TYPE_NAME("cortex-m33"),
		ARM_CPU_TYPE_NAME("cortex-m55"),
        NULL
    };

    mc->desc = "Cortex-M Generic";
    mc->init = cortexm_init;
    mc->valid_cpu_types = valid_cpu_types;

    prop = object_class_property_add(oc, "sysclk-hz", "uint32",
                                     cortexm_sysclk_hz, cortexm_sysclk_hz,
                                     NULL, NULL);
    object_property_set_default_uint(prop, 168000000);
    object_class_property_set_description(oc, "sysclk-hz",
                                          "Fixed system clock frequency in Hz");

    prop = object_class_property_add(oc, "num-irq", "uint32",
                                     cortexm_num_irq, cortexm_num_irq,
                                     NULL, NULL);
    object_property_set_default_uint(prop, 240);
    object_class_property_set_description(oc, "num-irq",
                                          "Number of external NVIC IRQ lines");

    /* SRAM pre-allocated as part of the SoC instantiation */
    mc->default_ram_size = 0;

	//TODO: Add when adding new device
	machine_class_allow_dynamic_sysbus_dev(mc, "stm32f2xx-usart");
	machine_class_allow_dynamic_sysbus_dev(mc, "stm32l4x5-rcc");
	machine_class_allow_dynamic_sysbus_dev(mc, "stm32f2xx-adc");
	machine_class_allow_dynamic_sysbus_dev(mc, "stm32f2xx-spi");
	machine_class_allow_dynamic_sysbus_dev(mc, "stm32f2xx-timer");
	machine_class_allow_dynamic_sysbus_dev(mc, "stm32f4xx-syscfg");
}

static const TypeInfo cortexm_machine_types[] = {
    {
        .name = TYPE_CORTEXM_MACHINE,
        .parent = TYPE_MACHINE,
        .instance_size = sizeof(CortexMMachineState),
        .class_init = cortexm_machine_init,
    },
};
DEFINE_TYPES(cortexm_machine_types)
