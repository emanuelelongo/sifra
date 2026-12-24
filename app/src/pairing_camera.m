#import <AppKit/AppKit.h>
#import <AVFoundation/AVFoundation.h>
#import <Vision/Vision.h>
#import <PDFKit/PDFKit.h>
#import <stdbool.h>
#import <CoreVideo/CoreVideo.h>
#import <string.h>

bool sifra_reduce_motion(void) {
    return NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion;
}

void sifra_set_application_icon(const uint8_t *png, size_t length) {
    @autoreleasepool {
        NSImage *icon = [[NSImage alloc] initWithData:[NSData dataWithBytes:png length:length]];
        if (icon != nil) {
            NSApplication.sharedApplication.applicationIconImage = icon;
        }
    }
}

@interface SifraPDFShareDelegate : NSObject <NSSharingServicePickerDelegate>
@end

static NSSharingServicePicker *sifraPDFSharePicker;

@implementation SifraPDFShareDelegate
- (void)sharingServicePicker:(NSSharingServicePicker *)picker didChooseSharingService:(NSSharingService *)service {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (sifraPDFSharePicker == picker) sifraPDFSharePicker = nil;
    });
}
@end

bool sifra_share_recovery_words_pdf(const uint8_t *bytes, size_t length) {
    @autoreleasepool {
        NSWindow *window = NSApplication.sharedApplication.keyWindow;
        NSView *view = window.contentView;
        if (view == nil || bytes == NULL || length == 0) return false;
        NSData *data = [NSData dataWithBytes:bytes length:length];
        NSItemProvider *provider = [[NSItemProvider alloc] init];
        provider.suggestedName = @"Sifra Recovery Words.pdf";
        [provider registerDataRepresentationForTypeIdentifier:@"com.adobe.pdf"
                                                   visibility:NSItemProviderRepresentationVisibilityAll
                                                  loadHandler:^NSProgress *(void (^completion)(NSData *, NSError *)) {
            completion(data, nil);
            return nil;
        }];
        static SifraPDFShareDelegate *delegate;
        if (delegate == nil) delegate = [[SifraPDFShareDelegate alloc] init];
        [sifraPDFSharePicker close];
        sifraPDFSharePicker = [[NSSharingServicePicker alloc] initWithItems:@[provider]];
        sifraPDFSharePicker.delegate = delegate;
        NSPoint point = [view convertPoint:window.mouseLocationOutsideOfEventStream fromView:nil];
        if (!NSPointInRect(point, view.bounds)) point = NSMakePoint(NSMidX(view.bounds), NSMidY(view.bounds));
        [sifraPDFSharePicker showRelativeToRect:NSMakeRect(point.x, point.y, 1, 1) ofView:view preferredEdge:NSMinYEdge];
        return true;
    }
}

typedef void (*SifraPreview)(const void *, const uint8_t *, size_t, size_t, size_t);

static NSArray<AVCaptureDevice *> *cameras(void) {
    return [AVCaptureDevice devicesWithMediaType:AVMediaTypeVideo];
}

char *sifra_pairing_cameras(void) {
    @autoreleasepool {
        NSMutableArray *devices = [NSMutableArray array];
        for (AVCaptureDevice *device in cameras()) {
            [devices addObject:@[device.uniqueID, device.localizedName]];
        }
        NSData *data = [NSJSONSerialization dataWithJSONObject:devices options:0 error:NULL];
        NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        return strdup(json.UTF8String ?: "[]");
    }
}

uint8_t *sifra_pairing_clipboard_png(size_t *length) {
    @autoreleasepool {
        *length = 0;
        NSData *data = [NSPasteboard.generalPasteboard dataForType:NSPasteboardTypePNG];
        if (data.length == 0 || data.length > 20 * 1024 * 1024) return NULL;
        uint8_t *bytes = malloc(data.length);
        if (bytes == NULL) return NULL;
        memcpy(bytes, data.bytes, data.length);
        *length = data.length;
        return bytes;
    }
}

char *sifra_recovery_qr_from_pdf(const uint8_t *bytes, size_t length, const char *prefix) {
    @autoreleasepool {
        PDFDocument *document = [[PDFDocument alloc] initWithData:[NSData dataWithBytes:bytes length:length]];
        if (document.pageCount == 0) return NULL;
        PDFPage *page = [document pageAtIndex:0];
        NSImage *preview = [page thumbnailOfSize:NSMakeSize(1200, 1700) forBox:kPDFDisplayBoxMediaBox];
        CGImageRef image = [preview CGImageForProposedRect:NULL context:nil hints:nil];
        if (image == NULL) return NULL;
        VNDetectBarcodesRequest *request = [[VNDetectBarcodesRequest alloc] init];
        request.symbologies = @[VNBarcodeSymbologyQR];
        VNImageRequestHandler *handler = [[VNImageRequestHandler alloc] initWithCGImage:image options:@{}];
        if (![handler performRequests:@[request] error:NULL]) return NULL;
        NSString *expected = [NSString stringWithUTF8String:prefix];
        for (VNBarcodeObservation *code in request.results) {
            NSString *text = code.payloadStringValue;
            if (text.length <= 256 && [text hasPrefix:expected]) return strdup(text.UTF8String);
        }
        return NULL;
    }
}

@interface SifraPairingCamera : NSObject <AVCaptureVideoDataOutputSampleBufferDelegate>
@property(nonatomic, copy) NSString *prefix;
@property(nonatomic) SifraPreview preview;
@property(nonatomic) const void *token;
@property(nonatomic) NSTimeInterval lastPreview;
@property(atomic, copy) NSString *found;
@end

@implementation SifraPairingCamera
- (void)captureOutput:(AVCaptureOutput *)output
 didOutputSampleBuffer:(CMSampleBufferRef)sample
       fromConnection:(AVCaptureConnection *)connection {
    if (self.found != nil) return;
    CVPixelBufferRef image = CMSampleBufferGetImageBuffer(sample);
    if (image == NULL) return;
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    if (now - self.lastPreview >= 0.1 && CVPixelBufferGetPlaneCount(image) > 0 &&
        CVPixelBufferLockBaseAddress(image, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
        self.lastPreview = now;
        self.preview(self.token, CVPixelBufferGetBaseAddressOfPlane(image, 0),
                     CVPixelBufferGetWidthOfPlane(image, 0), CVPixelBufferGetHeightOfPlane(image, 0),
                     CVPixelBufferGetBytesPerRowOfPlane(image, 0));
        CVPixelBufferUnlockBaseAddress(image, kCVPixelBufferLock_ReadOnly);
    }
    VNDetectBarcodesRequest *request = [[VNDetectBarcodesRequest alloc] init];
    request.symbologies = @[VNBarcodeSymbologyQR];
    VNImageRequestHandler *handler = [[VNImageRequestHandler alloc] initWithCVPixelBuffer:image options:@{}];
    if (![handler performRequests:@[request] error:NULL]) return;
    for (VNBarcodeObservation *code in request.results) {
        NSString *text = code.payloadStringValue;
        if (text.length <= 256 && [text hasPrefix:self.prefix]) {
            self.found = text;
            break;
        }
    }
}
@end

int sifra_scan_pairing_camera(const char *prefix, const char *deviceID, char *response, size_t capacity,
                            bool (*cancelled)(const void *), SifraPreview preview, const void *token) {
    @autoreleasepool {
        AVAuthorizationStatus status = [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo];
        if (status == AVAuthorizationStatusNotDetermined) {
            dispatch_semaphore_t ready = dispatch_semaphore_create(0);
            [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo completionHandler:^(BOOL granted) {
                dispatch_semaphore_signal(ready);
            }];
            NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + 30;
            while (dispatch_semaphore_wait(ready, dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC))) {
                if (cancelled(token) || NSProcessInfo.processInfo.systemUptime >= deadline) return 0;
            }
            status = [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo];
        }
        if (status != AVAuthorizationStatusAuthorized) return -1;
        if (cancelled(token)) return 0;

        AVCaptureDevice *device = [AVCaptureDevice deviceWithUniqueID:[NSString stringWithUTF8String:deviceID]];
        AVCaptureDeviceInput *input = device ? [AVCaptureDeviceInput deviceInputWithDevice:device error:NULL] : nil;
        AVCaptureVideoDataOutput *output = [[AVCaptureVideoDataOutput alloc] init];
        AVCaptureSession *session = [[AVCaptureSession alloc] init];
        if (input == nil || ![session canAddInput:input] || ![session canAddOutput:output]) return -2;

        SifraPairingCamera *delegate = [[SifraPairingCamera alloc] init];
        delegate.preview = preview;
        delegate.token = token;
        output.videoSettings = @{(NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange)};
        delegate.prefix = [NSString stringWithUTF8String:prefix];
        dispatch_queue_t queue = dispatch_queue_create("com.sifra.pairing-camera", DISPATCH_QUEUE_SERIAL);
        output.alwaysDiscardsLateVideoFrames = YES;
        [output setSampleBufferDelegate:delegate queue:queue];
        [session addInput:input];
        [session addOutput:output];
        if ([session canSetSessionPreset:AVCaptureSessionPreset1280x720]) session.sessionPreset = AVCaptureSessionPreset1280x720;
        [session startRunning];
        NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + 120;
        while (delegate.found == nil && !cancelled(token) && NSProcessInfo.processInfo.systemUptime < deadline) {
            [NSThread sleepForTimeInterval:0.1];
        }
        [session stopRunning];
        [output setSampleBufferDelegate:nil queue:NULL];
        dispatch_sync(queue, ^{});
        return !cancelled(token) && [delegate.found getCString:response maxLength:capacity encoding:NSUTF8StringEncoding] ? 1 : 0;
    }
}
