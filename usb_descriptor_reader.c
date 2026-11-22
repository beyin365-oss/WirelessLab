#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <libusb-1.0/libusb.h>

int main(void) {
    const char *fd_value = getenv("TERMUX_USB_FD");

    if (fd_value == NULL) {
        printf("USB file descriptor not supplied.\n");
        return 1;
    }

    char *end;
    long fd = strtol(fd_value, &end, 10);

    if (*fd_value == '\0' || *end != '\0' || fd < 0) {
        printf("Invalid USB file descriptor.\n");
        return 1;
    }

    libusb_context *context = NULL;
    libusb_device_handle *handle = NULL;

    int result = libusb_set_option(
        NULL,
        LIBUSB_OPTION_NO_DEVICE_DISCOVERY
    );

    if (result != LIBUSB_SUCCESS) {
        printf("USB option setup failed: %s\n",
               libusb_error_name(result));
        return 1;
    }

    result = libusb_init(&context);

    if (result != LIBUSB_SUCCESS) {
        printf("Initialization failed: %s\n",
               libusb_error_name(result));
        return 1;
    }

    result = libusb_wrap_sys_device(
        context,
        (intptr_t)fd,
        &handle
    );

    if (result != LIBUSB_SUCCESS) {
        printf("USB attachment failed: %s\n",
               libusb_error_name(result));
        libusb_exit(context);
        return 1;
    }

    struct libusb_device_descriptor descriptor;

    result = libusb_get_device_descriptor(
        libusb_get_device(handle),
        &descriptor
    );

    if (result == LIBUSB_SUCCESS) {
        unsigned char manufacturer[256] = {0};
        unsigned char product[256] = {0};

        int manufacturer_length = -1;
        int product_length = -1;

        if (descriptor.iManufacturer) {
            manufacturer_length =
                libusb_get_string_descriptor_ascii(
                    handle,
                    descriptor.iManufacturer,
                    manufacturer,
                    sizeof(manufacturer) - 1
                );
        }

        if (descriptor.iProduct) {
            product_length =
                libusb_get_string_descriptor_ascii(
                    handle,
                    descriptor.iProduct,
                    product,
                    sizeof(product) - 1
                );
        }

        printf("\n========== USB DESCRIPTOR ==========\n");
        printf("Vendor ID: %04X\n", descriptor.idVendor);
        printf("Product ID: %04X\n", descriptor.idProduct);

        printf("Manufacturer: %s\n",
               manufacturer_length > 0
                   ? (char *)manufacturer
                   : "UNAVAILABLE");

        printf("Product: %s\n",
               product_length > 0
                   ? (char *)product
                   : "UNAVAILABLE");

        printf("USB Version: %x.%02x\n",
               descriptor.bcdUSB >> 8,
               descriptor.bcdUSB & 0xff);

        printf("Device Class: %u\n",
               descriptor.bDeviceClass);

        printf("====================================\n");
    } else {
        printf("Descriptor reading failed: %s\n",
               libusb_error_name(result));
    }

    libusb_close(handle);
    libusb_exit(context);

    return result == LIBUSB_SUCCESS ? 0 : 1;
}
