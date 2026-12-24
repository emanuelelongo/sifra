#import <CloudKit/CloudKit.h>

NS_ASSUME_NONNULL_BEGIN

extern NSString *const SifraCloudKitContainerID;
extern NSString *const SifraCloudKitErrorDomain;

typedef void (^SifraCloudKitResult)(NSDictionary<NSString *, id> *_Nullable result, NSData *_Nullable data,
                                    NSError *_Nullable error);

void SifraCloudKitRequest(NSDictionary<NSString *, id> *request, NSData *_Nullable bytes,
                          SifraCloudKitResult complete) __attribute__((swift_async(none)));
void SifraCloudKitShare(NSString *account, NSString *location, NSString *title,
                        void (^complete)(CKShare *_Nullable, NSError *_Nullable))
    __attribute__((swift_async(none)));
void SifraCloudKitAccept(CKShareMetadata *metadata, void (^complete)(NSError *_Nullable))
    __attribute__((swift_async(none)));

NS_ASSUME_NONNULL_END
