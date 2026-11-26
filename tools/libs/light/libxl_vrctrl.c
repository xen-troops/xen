/*
 * Copyright (C) 2026 EPAM Systems Inc.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation; version 2.1 only. with the special
 * exception on linking described in file LICENSE.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 */

#include "libxl_internal.h"

static int libxl__device_vrctrl_setdefault(libxl__gc *gc, uint32_t domid,
                                           libxl_device_vrctrl *vrctrl,
                                           bool hotplug)
{
    return libxl__resolve_domid(gc, vrctrl->backend_domname,
                                &vrctrl->backend_domid);
}

static int libxl__vrctrl_from_xenstore(libxl__gc *gc, const char *libxl_path,
                                       libxl_devid devid,
                                       libxl_device_vrctrl *vrctrl)
{
    const char *tmp;
    int rc;

    vrctrl->devid = devid;
    rc = libxl__xs_read_mandatory(gc, XBT_NULL,
                                  GCSPRINTF("%s/backend", libxl_path),
                                  &tmp);
    if (rc) return rc;

    rc = libxl__backendpath_parse_domid(gc, tmp, &vrctrl->backend_domid);
    if (rc) return rc;

    return 0;
}

static void libxl__update_config_vrctrl(libxl__gc *gc,
                                        libxl_device_vrctrl *dst,
                                        libxl_device_vrctrl *src)
{
    dst->devid = src->devid;
}

static int libxl_device_vrctrl_compare(libxl_device_vrctrl *d1,
                                       libxl_device_vrctrl *d2)
{
    return COMPARE_DEVID(d1, d2);
}

static void libxl__device_vrctrl_add(libxl__egc *egc, uint32_t domid,
                                     libxl_device_vrctrl *vrctrl,
                                     libxl__ao_device *aodev)
{
    libxl__device_add_async(egc, domid, &libxl__vrctrl_devtype, vrctrl, aodev);
}

static int libxl__set_xenstore_vrctrl(libxl__gc *gc, uint32_t domid,
                                      libxl_device_vrctrl *vrctrl,
                                      flexarray_t *back, flexarray_t *front,
                                      flexarray_t *ro_front)
{
    int rc;

    /*
     * The policy goes to the backend directory: the guest can read it,
     * but cannot change the resources and regions it is allowed to use.
     */
    rc = flexarray_append_pair(back, "guest-id",
                               GCSPRINTF("%u", vrctrl->guest_id));
    if (rc) return rc;

    rc = flexarray_append_pair(back, "rpmsg-mfis",
                               GCSPRINTF("%u", vrctrl->rpmsg_mfis));
    if (rc) return rc;

    if (vrctrl->exclusive) {
        rc = flexarray_append_pair(back, "exclusive", vrctrl->exclusive);
        if (rc) return rc;
    }

    if (vrctrl->shared) {
        rc = flexarray_append_pair(back, "shared", vrctrl->shared);
        if (rc) return rc;
    }

    if (vrctrl->regions) {
        rc = flexarray_append_pair(back, "regions", vrctrl->regions);
        if (rc) return rc;
    }

    return 0;
}

static LIBXL_DEFINE_UPDATE_DEVID(vrctrl)
static LIBXL_DEFINE_DEVICE_FROM_TYPE(vrctrl)
static LIBXL_DEFINE_DEVICES_ADD(vrctrl)

DEFINE_DEVICE_TYPE_STRUCT(vrctrl, VRCTRL, vrctrls,
    .update_config = (device_update_config_fn_t) libxl__update_config_vrctrl,
    .from_xenstore = (device_from_xenstore_fn_t) libxl__vrctrl_from_xenstore,
    .set_xenstore_config = (device_set_xenstore_config_fn_t)
                           libxl__set_xenstore_vrctrl
);

/*
 * Local variables:
 * mode: C
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
