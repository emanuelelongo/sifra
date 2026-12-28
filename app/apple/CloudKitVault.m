#import "CloudKitVault.h"
#import <TargetConditionals.h>
#if TARGET_OS_OSX
#import <AppKit/AppKit.h>
#import <Security/SecTask.h>
#import <objc/runtime.h>
#endif

NSString *const SifraCloudKitContainerID = @"iCloud.com.sifra.vault";
NSString *const SifraCloudKitErrorDomain = @"com.sifra.cloudkit";
static NSString *const ZonePrefix = @"vault-";
static NSString *const RecordName = @"vault";
static NSString *const RecordType = @"Vault";
static NSString *const NameField = @"name";
static NSString *const AssetField = @"encryptedVault";

static NSError *failure(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:SifraCloudKitErrorDomain code:code
                            userInfo:@{NSLocalizedDescriptionKey: message}];
}

static BOOL isCloudError(NSError *error, CKErrorCode code) {
    return [error.domain isEqualToString:CKErrorDomain] && error.code == code;
}

static BOOL isMissing(NSError *error) {
    return isCloudError(error, CKErrorUnknownItem) || isCloudError(error, CKErrorZoneNotFound);
}

static CKContainer *container(void) {
    return [CKContainer containerWithIdentifier:SifraCloudKitContainerID];
}

static void withAccount(NSString *expected, void (^complete)(CKContainer *, NSString *, NSError *)) {
#if TARGET_OS_OSX
    SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
    NSArray *containers = task ? CFBridgingRelease(SecTaskCopyValueForEntitlement(
        task, CFSTR("com.apple.developer.icloud-container-identifiers"), NULL)) : nil;
    if (task) CFRelease(task);
    if (![containers isKindOfClass:NSArray.class] || ![containers containsObject:SifraCloudKitContainerID]) {
        complete(nil, nil, failure(2, @"iCloud sync requires a signed Sifra build with CloudKit enabled."));
        return;
    }
#endif
    CKContainer *cloud = container();
    [cloud fetchUserRecordIDWithCompletionHandler:^(CKRecordID *user, NSError *error) {
        if (!user || error) {
            complete(nil, nil, isCloudError(error, CKErrorNotAuthenticated) ?
                     failure(2, @"Sign in to iCloud on this device to use iCloud sync.") : error);
        } else if (expected.length && ![expected isEqualToString:user.recordName]) {
            complete(nil, nil, failure(2, @"Switch to the iCloud account that linked this vault."));
        } else {
            complete(cloud, user.recordName, nil);
        }
    }];
}

static CKRecordZoneID *zoneForLocation(NSString *location) {
    NSArray<NSString *> *parts = [location componentsSeparatedByString:@":"];
    if (parts.count != 2 || ![parts[0] hasPrefix:ZonePrefix] || parts[0].length <= ZonePrefix.length) return nil;
    return [[CKRecordZoneID alloc] initWithZoneName:parts[0]
                                         ownerName:parts[1].length ? parts[1] : CKCurrentUserDefaultName];
}

static NSString *locationForZone(CKRecordZoneID *zone, BOOL shared) {
    return [NSString stringWithFormat:@"%@:%@", zone.zoneName, shared ? zone.ownerName : @""];
}

static NSDictionary *vaultInfo(CKRecord *record, NSString *location) {
    NSString *name = record[NameField];
    if (![record.recordType isEqualToString:RecordType] ||
        ![name isKindOfClass:NSString.class] || ![name.pathExtension.lowercaseString isEqualToString:@"vault"]) return nil;
    return @{@"id": location, @"name": name, @"revision": record.recordChangeTag ?: @""};
}

static CKRecordID *vaultRecordID(CKRecordZoneID *zone) {
    return [[CKRecordID alloc] initWithRecordName:RecordName zoneID:zone];
}

static void listBatch(CKDatabase *database, BOOL shared, NSArray<CKRecordID *> *ids,
                      NSUInteger offset, NSMutableArray *files, void (^complete)(NSError *)) {
    if (offset >= ids.count) { complete(nil); return; }
    NSUInteger count = MIN(100, ids.count - offset);
    CKFetchRecordsOperation *operation = [[CKFetchRecordsOperation alloc]
        initWithRecordIDs:[ids subarrayWithRange:NSMakeRange(offset, count)]];
    // Fetch names only, so opening the list never downloads vault payloads.
    operation.desiredKeys = @[NameField];
    operation.fetchRecordsCompletionBlock = ^(NSDictionary<CKRecordID *, CKRecord *> *records, NSError *error) {
        NSDictionary *failures = error.userInfo[CKPartialErrorsByItemIDKey];
        BOOL missingOnly = failures.count > 0;
        for (NSError *failure in failures.allValues) missingOnly &= isMissing(failure);
        if (error && !missingOnly && !isMissing(error)) { complete(error); return; }
        for (CKRecord *record in records.allValues) {
            NSDictionary *info = vaultInfo(record, locationForZone(record.recordID.zoneID, shared));
            if (info) [files addObject:info];
        }
        listBatch(database, shared, ids, offset + count, files, complete);
    };
    [database addOperation:operation];
}

static void listRecords(CKDatabase *database, BOOL shared, NSMutableArray *files,
                        void (^complete)(NSError *)) {
    [database fetchAllRecordZonesWithCompletionHandler:^(NSArray<CKRecordZone *> *zones, NSError *error) {
        if (error) { complete(error); return; }
        NSMutableArray<CKRecordID *> *ids = [NSMutableArray array];
        for (CKRecordZone *zone in zones) {
            if ([zone.zoneID.zoneName hasPrefix:ZonePrefix]) [ids addObject:vaultRecordID(zone.zoneID)];
        }
        listBatch(database, shared, ids, 0, files, complete);
    }];
}

static void fetchVault(CKDatabase *database, CKRecordID *recordID, BOOL includeAsset,
                       void (^complete)(CKRecord *, NSError *)) {
    if (includeAsset) {
        [database fetchRecordWithID:recordID completionHandler:complete];
        return;
    }
    CKFetchRecordsOperation *operation = [[CKFetchRecordsOperation alloc] initWithRecordIDs:@[recordID]];
    operation.desiredKeys = @[NameField];
    operation.fetchRecordsCompletionBlock = ^(NSDictionary *records, NSError *error) {
        NSError *itemError = error.userInfo[CKPartialErrorsByItemIDKey][recordID];
        complete(records[recordID], itemError ?: error);
    };
    [database addOperation:operation];
}

static void modify(CKDatabase *database, CKRecord *record, void (^complete)(CKRecord *, NSError *)) {
    CKModifyRecordsOperation *operation = [[CKModifyRecordsOperation alloc] initWithRecordsToSave:@[record]
                                                                               recordIDsToDelete:nil];
    operation.savePolicy = CKRecordSaveIfServerRecordUnchanged;
    operation.modifyRecordsCompletionBlock = ^(NSArray<CKRecord *> *records, NSArray *deleted, NSError *error) {
        (void)deleted;
        NSError *itemError = error.userInfo[CKPartialErrorsByItemIDKey][record.recordID];
        complete(records.firstObject, itemError ?: error);
    };
    [database addOperation:operation];
}

static void waitForSharedVault(CKDatabase *database, CKRecordID *recordID, NSUInteger attempt,
                               void (^complete)(NSError *)) {
    fetchVault(database, recordID, NO, ^(CKRecord *record, NSError *error) {
        if (!record && attempt < 3 && isMissing(error)) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(NSEC_PER_SEC << attempt)),
                           dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                waitForSharedVault(database, recordID, attempt + 1, complete);
            });
        } else {
            complete(record ? nil : (error ?: failure(2, @"The shared vault is unavailable.")));
        }
    });
}

void SifraCloudKitAccept(CKShareMetadata *metadata, void (^complete)(NSError *)) {
    if (![metadata.containerIdentifier isEqualToString:SifraCloudKitContainerID] ||
        ![metadata.share.recordID.recordName isEqualToString:CKRecordNameZoneWideShare] ||
        ![metadata.share.recordID.zoneID.zoneName hasPrefix:ZonePrefix]) {
        complete(failure(2, @"This invitation is for a different app or vault."));
        return;
    }
    if (metadata.participantRole == CKShareParticipantRoleOwner) { complete(nil); return; }
    CKContainer *cloud = container();
    CKRecordID *recordID = vaultRecordID(metadata.share.recordID.zoneID);
    if (metadata.participantStatus == CKShareParticipantAcceptanceStatusAccepted) {
        waitForSharedVault(cloud.sharedCloudDatabase, recordID, 0, complete);
    } else {
        [cloud acceptShareMetadata:metadata completionHandler:^(CKShare *share, NSError *error) {
            if (!error && share) waitForSharedVault(cloud.sharedCloudDatabase, recordID, 0, complete);
            else complete(error ?: failure(2, @"Could not accept this invitation."));
        }];
    }
}

void SifraCloudKitRequest(NSDictionary<NSString *, id> *request, NSData *bytes, SifraCloudKitResult complete) {
    NSString *action = request[@"action"];
    withAccount(request[@"account"], ^(CKContainer *cloud, NSString *account, NSError *error) {
        if (!cloud) { complete(nil, nil, error ?: failure(2, @"iCloud is unavailable.")); return; }
        if ([action isEqualToString:@"account"]) {
            complete(@{@"account":account}, nil, nil);
            return;
        }
        if ([action isEqualToString:@"list"]) {
            NSMutableArray *files = [NSMutableArray array];
            listRecords(cloud.privateCloudDatabase, NO, files, ^(NSError *error) {
                if (error) { complete(nil, nil, error); return; }
                listRecords(cloud.sharedCloudDatabase, YES, files, ^(NSError *error) {
                    complete(@{@"files":files, @"account":account}, nil, error);
                });
            });
            return;
        }
        if ([action isEqualToString:@"join"]) {
            NSURL *url = [NSURL URLWithString:request[@"url"] ?: @""];
            if (![url.scheme.lowercaseString isEqualToString:@"https"] ||
                ![@[@"icloud.com", @"www.icloud.com"] containsObject:url.host.lowercaseString ?: @""]) {
                complete(nil, nil, failure(2, @"Paste the iCloud invitation link."));
                return;
            }
            [cloud fetchShareMetadataWithURL:url completionHandler:^(CKShareMetadata *metadata, NSError *error) {
                if (!metadata || error) { complete(nil, nil, error ?: failure(2, @"This invitation is unavailable.")); return; }
                SifraCloudKitAccept(metadata, ^(NSError *error) { complete(@{}, nil, error); });
            }];
            return;
        }
        NSString *location = request[@"id"];
        CKRecordZoneID *zone = zoneForLocation(location);
        if (!zone) { complete(nil, nil, failure(2, @"The iCloud vault location is invalid.")); return; }
        BOOL shared = ![zone.ownerName isEqualToString:CKCurrentUserDefaultName];
        CKDatabase *database = shared ? cloud.sharedCloudDatabase : cloud.privateCloudDatabase;
        CKRecordID *recordID = vaultRecordID(zone);
        if ([action isEqualToString:@"delete"]) {
            if (shared || ![request[@"account"] length] || ![request[@"name"] length]) {
                complete(nil, nil, failure(2, @"Only the owner can delete an iCloud vault."));
                return;
            }
            fetchVault(database, recordID, NO, ^(CKRecord *record, NSError *error) {
                if (error) {
                    if (isMissing(error)) complete(@{}, nil, nil);
                    else complete(nil, nil, error);
                    return;
                }
                NSDictionary *info = record ? vaultInfo(record, location) : nil;
                if (![info[@"name"] isEqualToString:request[@"name"]]) {
                    complete(nil, nil, failure(2, @"The iCloud vault changed. Reopen the vault list and try again."));
                    return;
                }
                // Each vault has its own zone. Deleting it also ends zone-wide sharing.
                [database deleteRecordZoneWithID:zone completionHandler:^(CKRecordZoneID *deleted, NSError *error) {
                    if (deleted || isMissing(error)) complete(@{}, nil, nil);
                    else complete(nil, nil, error ?: failure(2, @"iCloud did not confirm the deletion."));
                }];
            });
            return;
        }
        fetchVault(database, recordID, [action isEqualToString:@"get"], ^(CKRecord *record, NSError *error) {
            BOOL missing = isMissing(error);
            if (error && !missing) { complete(nil, nil, error); return; }
            if ([action isEqualToString:@"get"]) {
                if (!record) { complete(@{@"account":account}, nil, nil); return; }
                NSMutableDictionary *info = [vaultInfo(record, location) mutableCopy];
                CKAsset *asset = record[AssetField];
                if (!info || ![asset isKindOfClass:CKAsset.class] || !asset.fileURL) {
                    complete(nil, nil, failure(2, @"The iCloud vault is unavailable or invalid."));
                    return;
                }
                NSError *fileError;
                NSData *data = [NSData dataWithContentsOfURL:asset.fileURL options:0 error:&fileError];
                if (!data) { complete(nil, nil, fileError); return; }
                info[@"account"] = account;
                if (!shared) { complete(info, data, nil); return; }
                CKRecordID *shareID = [[CKRecordID alloc] initWithRecordName:CKRecordNameZoneWideShare zoneID:zone];
                [database fetchRecordWithID:shareID completionHandler:^(CKRecord *record, NSError *error) {
                    if (error) { complete(nil, nil, error); return; }
                    CKShare *share = [record isKindOfClass:CKShare.class] ? (CKShare *)record : nil;
                    if (!share.currentUserParticipant) {
                        complete(nil, nil, failure(2, @"The permissions for this iCloud vault are unavailable."));
                        return;
                    }
                    info[@"read_only"] = @(share.currentUserParticipant.permission != CKShareParticipantPermissionReadWrite);
                    complete(info, data, nil);
                }];
                return;
            }
            NSString *revision = request[@"revision"] ?: @"";
            if (![action isEqualToString:@"put"] || !bytes ||
                (record ? (!revision.length || ![revision isEqualToString:record.recordChangeTag]) :
                         (revision.length || shared))) {
                complete(nil, nil, failure(1, @"The iCloud vault changed during sync."));
                return;
            }
            void (^save)(NSError *) = ^(NSError *zoneError) {
                if (zoneError) { complete(nil, nil, zoneError); return; }
                NSURL *temporary = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
                    [@"sifra-cloudkit-" stringByAppendingString:NSUUID.UUID.UUIDString]]];
                NSError *fileError;
                if (![bytes writeToURL:temporary options:NSDataWritingAtomic error:&fileError]) {
                    complete(nil, nil, fileError);
                    return;
                }
                CKRecord *updated = record ?: [[CKRecord alloc] initWithRecordType:RecordType recordID:recordID];
                updated[NameField] = record[NameField] ?: request[@"name"];
                updated[AssetField] = [[CKAsset alloc] initWithFileURL:temporary];
                modify(database, updated, ^(CKRecord *saved, NSError *error) {
                    [NSFileManager.defaultManager removeItemAtURL:temporary error:nil];
                    if (isCloudError(error, CKErrorServerRecordChanged) || isMissing(error) ||
                        (shared && isCloudError(error, CKErrorPermissionFailure))) {
                        error = failure(1, @"The iCloud vault changed during sync.");
                    }
                    complete(saved ? vaultInfo(saved, location) : nil, nil, error);
                });
            };
            if (isCloudError(error, CKErrorZoneNotFound)) {
                CKRecordZone *newZone = [[CKRecordZone alloc] initWithZoneID:zone];
                [database saveRecordZone:newZone completionHandler:^(CKRecordZone *created, NSError *error) {
                    save(created ? nil : error);
                }];
            } else {
                save(nil);
            }
        });
    });
}

void SifraCloudKitShare(NSString *account, NSString *location, NSString *title,
                        void (^complete)(CKShare *, NSError *)) {
    CKRecordZoneID *zone = zoneForLocation(location);
    if (!zone || ![zone.ownerName isEqualToString:CKCurrentUserDefaultName]) {
        complete(nil, failure(2, @"Only the owner can manage sharing for this vault."));
        return;
    }
    withAccount(account, ^(CKContainer *cloud, NSString *user, NSError *error) {
        (void)user;
        if (!cloud) { complete(nil, error); return; }
        CKDatabase *database = cloud.privateCloudDatabase;
        CKRecordID *shareID = [[CKRecordID alloc] initWithRecordName:CKRecordNameZoneWideShare zoneID:zone];
        [database fetchRecordWithID:shareID completionHandler:^(CKRecord *record, NSError *error) {
            if (isCloudError(error, CKErrorUnknownItem)) {
                CKShare *share = [[CKShare alloc] initWithRecordZoneID:zone];
                share[CKShareTitleKey] = title;
                share.publicPermission = CKShareParticipantPermissionNone;
                modify(database, share, ^(CKRecord *saved, NSError *error) {
                    if (isCloudError(error, CKErrorServerRecordChanged)) {
                        [database fetchRecordWithID:shareID completionHandler:^(CKRecord *record, NSError *error) {
                            complete((CKShare *)record, error);
                        }];
                    } else {
                        complete((CKShare *)saved, error);
                    }
                });
            } else {
                complete((CKShare *)record, error);
            }
        }];
    });
}

#if TARGET_OS_OSX
static NSString *invitationResult;
static void acceptedInvitation(id delegate, SEL selector, NSApplication *application, CKShareMetadata *metadata) {
    (void)delegate;
    (void)selector;
    (void)application;
    SifraCloudKitAccept(metadata, ^(NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            invitationResult = error ? error.localizedDescription : @"";
        });
    });
}

void sifra_cloudkit_install_invite_handler(void) {
    id delegate = NSApplication.sharedApplication.delegate;
    // Keep winit's application delegate and add only the CloudKit callback.
    if (delegate) class_addMethod(object_getClass(delegate),
        @selector(application:userDidAcceptCloudKitShareWithMetadata:), (IMP)acceptedInvitation, "v@:@@");
}

char *sifra_cloudkit_take_invite(void) {
    if (!invitationResult) return NULL;
    char *result = strdup(invitationResult.UTF8String);
    invitationResult = nil;
    return result;
}

@interface SifraCloudSharingDelegate : NSObject <NSCloudSharingServiceDelegate>
@end

@implementation SifraCloudSharingDelegate
- (NSCloudKitSharingServiceOptions)optionsForSharingService:(NSSharingService *)service
                                             shareProvider:(NSItemProvider *)provider {
    (void)service;
    (void)provider;
    return NSCloudKitSharingServiceAllowPrivate | NSCloudKitSharingServiceAllowReadOnly |
        NSCloudKitSharingServiceAllowReadWrite;
}
@end

typedef void (*CloudKitCallback)(void *, const void *, size_t, const void *, size_t, NSInteger, const char *);

void sifra_cloudkit_request(const uint8_t *json, size_t jsonSize, const uint8_t *data, size_t dataSize,
                             void *context, CloudKitCallback callback) {
    @autoreleasepool {
        NSData *parameters = [NSData dataWithBytes:json length:jsonSize];
        NSDictionary *request = [NSJSONSerialization JSONObjectWithData:parameters options:0 error:nil];
        NSData *bytes = data ? [NSData dataWithBytes:data length:dataSize] : nil;
        SifraCloudKitRequest(request, bytes, ^(NSDictionary *result, NSData *data, NSError *error) {
            NSData *response = result ? [NSJSONSerialization dataWithJSONObject:result options:0 error:nil] : nil;
            NSInteger code = [error.domain isEqualToString:SifraCloudKitErrorDomain] ? error.code : 2;
            callback(context, response.bytes, response.length, data.bytes, data.length, error ? code : 0,
                     error.localizedDescription.UTF8String);
        });
    }
}

void sifra_cloudkit_show_sharing(const char *account, const char *location, const char *title,
                                  void *context, CloudKitCallback callback) {
    @autoreleasepool {
        SifraCloudKitShare(@(account), @(location), @(title), ^(CKShare *share, NSError *error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (share) {
                    NSItemProvider *provider = [[NSItemProvider alloc] init];
                    [provider registerCloudKitShare:share container:container()];
                    NSSharingService *service = [NSSharingService sharingServiceNamed:NSSharingServiceNameCloudSharing];
                    if ([service canPerformWithItems:@[provider]]) {
                        static SifraCloudSharingDelegate *delegate;
                        if (!delegate) delegate = [[SifraCloudSharingDelegate alloc] init];
                        service.delegate = delegate;
                        [service performWithItems:@[provider]];
                        callback(context, NULL, 0, NULL, 0, 0, NULL);
                        return;
                    }
                }
                NSString *message = error.localizedDescription ?: @"Could not open iCloud sharing.";
                callback(context, NULL, 0, NULL, 0, 2, message.UTF8String);
            });
        });
    }
}
#endif
