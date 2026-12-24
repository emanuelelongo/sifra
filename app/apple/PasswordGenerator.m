#import <AppKit/AppKit.h>
#import <CoreText/CoreText.h>

extern uint8_t sifra_generate_native_password(size_t length, bool upper, bool lower, bool digits,
    const char *symbols, size_t symbolLength, bool pronounceable, char *output, size_t capacity);

static NSFont *sifraPanelFont(CGFloat size, BOOL emphasis) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (NSString *file in @[@"IBMPlexMono-Regular", @"IBMPlexMono-SemiBold"]) {
            NSURL *url = [NSBundle.mainBundle URLForResource:file withExtension:@"ttf" subdirectory:@"plex-mono"];
            if (url) CTFontManagerRegisterFontsForURL((__bridge CFURLRef)url, kCTFontManagerScopeProcess, NULL);
        }
    });
    NSString *name = emphasis ? @"IBMPlexMono-SmBld" : @"IBMPlexMono";
    return [NSFont fontWithName:name size:size] ?: [NSFont systemFontOfSize:size weight:emphasis ? NSFontWeightSemibold : NSFontWeightRegular];
}

@interface SifraPasswordPanel : NSObject <NSTextFieldDelegate>
@property NSPanel *panel;
@property NSTextField *heading;
@property NSTextField *preview;
@property NSTextField *lengthLabel;
@property NSTextField *symbolsField;
@property NSTextField *message;
@property NSView *meter;
@property NSView *strength;
@property NSSlider *length;
@property NSButton *upper;
@property NSButton *lower;
@property NSButton *digits;
@property NSButton *symbols;
@property NSButton *pronounceable;
@property NSButton *usePassword;
@property NSString *appliedSymbols;
@property NSString *result;
@property int outcome;
@property BOOL activity;
@property id activityMonitor;
- (instancetype)initWithSymbols:(NSString *)symbols;
- (void)finish:(int)outcome;
- (void)applyTypography:(BOOL)mono;
- (void)changed:(id)sender;
@end

@implementation SifraPasswordPanel

- (NSButton *)checkbox:(NSString *)title x:(CGFloat)x y:(CGFloat)y checked:(BOOL)checked {
    NSButton *box = [NSButton checkboxWithTitle:title target:self action:@selector(changed:)];
    box.frame = NSMakeRect(x, y, 195, 24);
    box.state = checked ? NSControlStateValueOn : NSControlStateValueOff;
    [self.panel.contentView addSubview:box];
    return box;
}

- (NSButton *)button:(NSString *)title action:(SEL)action frame:(NSRect)frame {
    NSButton *button = [NSButton buttonWithTitle:title target:self action:action];
    button.frame = frame;
    [self.panel.contentView addSubview:button];
    return button;
}

- (instancetype)initWithSymbols:(NSString *)symbols {
    self = [super init];
    if (!self) return nil;
    self.panel = [[NSPanel alloc] initWithContentRect:NSMakeRect(0, 0, 460, 315)
        styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    self.panel.title = @"Password generator";
    self.panel.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    NSView *content = self.panel.contentView;

    NSTextField *title = [NSTextField labelWithString:@"Password generator"];
    self.heading = title;
    title.font = [NSFont systemFontOfSize:17 weight:NSFontWeightSemibold];
    title.frame = NSMakeRect(24, 268, 412, 24);
    [content addSubview:title];

    self.preview = [NSTextField labelWithString:@""];
    self.preview.alignment = NSTextAlignmentCenter;
    self.preview.font = [NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular];
    self.preview.frame = NSMakeRect(24, 226, 412, 26);
    [self.preview setAccessibilityLabel:@"Generated password"];
    [content addSubview:self.preview];

    self.meter = [[NSView alloc] initWithFrame:NSMakeRect(24, 222, 412, 3)];
    self.meter.wantsLayer = YES;
    self.meter.layer.cornerRadius = 1.5;
    self.meter.layer.backgroundColor = NSColor.separatorColor.CGColor;
    [self.meter setAccessibilityElement:YES];
    [self.meter setAccessibilityRole:NSAccessibilityLevelIndicatorRole];
    [self.meter setAccessibilityLabel:@"Password strength"];
    [content addSubview:self.meter];
    self.strength = [[NSView alloc] initWithFrame:NSZeroRect];
    self.strength.wantsLayer = YES;
    self.strength.layer.cornerRadius = 1.5;
    [self.meter addSubview:self.strength];

    NSTextField *lengthTitle = [NSTextField labelWithString:@"Length"];
    lengthTitle.frame = NSMakeRect(24, 186, 58, 19);
    [content addSubview:lengthTitle];
    self.length = [NSSlider sliderWithValue:20 minValue:10 maxValue:48 target:self action:@selector(changed:)];
    self.length.frame = NSMakeRect(86, 185, 308, 23);
    self.length.continuous = YES;
    [self.length setAccessibilityLabel:@"Password length"];
    [content addSubview:self.length];
    self.lengthLabel = [NSTextField labelWithString:@""];
    self.lengthLabel.alignment = NSTextAlignmentRight;
    self.lengthLabel.frame = NSMakeRect(399, 186, 37, 19);
    [content addSubview:self.lengthLabel];

    self.upper = [self checkbox:@"Uppercase (A–Z)" x:24 y:151 checked:YES];
    self.lower = [self checkbox:@"Lowercase (a–z)" x:246 y:151 checked:YES];
    self.digits = [self checkbox:@"Digits" x:24 y:120 checked:YES];
    self.pronounceable = [self checkbox:@"Pronounceable" x:246 y:120 checked:NO];
    self.symbols = [self checkbox:@"Symbols" x:24 y:87 checked:YES];
    self.symbols.frame = NSMakeRect(24, 87, 94, 24);
    self.appliedSymbols = symbols;
    self.symbolsField = [NSTextField textFieldWithString:symbols];
    self.symbolsField.frame = NSMakeRect(123, 87, 313, 24);
    self.symbolsField.font = self.preview.font;
    self.symbolsField.delegate = self;
    self.symbolsField.target = self;
    self.symbolsField.action = @selector(refresh:);
    self.symbolsField.placeholderString = @"No symbols";
    [self.symbolsField setAccessibilityLabel:@"Symbols"];
    [content addSubview:self.symbolsField];

    self.message = [NSTextField labelWithString:@""];
    self.message.font = [NSFont systemFontOfSize:12];
    self.message.frame = NSMakeRect(24, 55, 412, 23);
    [content addSubview:self.message];
    NSButton *cancel = [self button:@"Cancel" action:@selector(cancel:) frame:NSMakeRect(24, 16, 86, 30)];
    cancel.keyEquivalent = @"\e";
    [self button:@"Refresh" action:@selector(refresh:) frame:NSMakeRect(201, 16, 86, 30)];
    self.usePassword = [self button:@"Use this password" action:@selector(use:) frame:NSMakeRect(292, 16, 144, 30)];
    [self.panel setInitialFirstResponder:self.length];
    [self.panel recalculateKeyViewLoop];
    return self;
}

- (void)applyTypography:(BOOL)mono {
    for (NSView *view in self.panel.contentView.subviews) {
        if (![view isKindOfClass:NSButton.class] && ![view isKindOfClass:NSTextField.class]) continue;
        NSControl *control = (NSControl *)view;
        CGFloat size = control.font.pointSize;
        BOOL heading = control == self.heading;
        if (mono) {
            control.font = sifraPanelFont(size, heading);
        } else if (control == self.preview || control == self.symbolsField) {
            control.font = [NSFont monospacedSystemFontOfSize:size weight:NSFontWeightRegular];
        } else {
            control.font = [NSFont systemFontOfSize:size weight:heading ? NSFontWeightSemibold : NSFontWeightRegular];
        }
    }
}

- (void)generateApplyingSymbols:(BOOL)apply {
    NSInteger length = self.length.integerValue;
    self.lengthLabel.stringValue = [NSString stringWithFormat:@"%ld", (long)length];
    BOOL symbolsOn = self.symbols.state == NSControlStateValueOn;
    self.symbolsField.enabled = symbolsOn;
    NSString *symbols = apply ? self.symbolsField.stringValue : self.appliedSymbols;
    char buffer[128] = {0};
    uint8_t level = sifra_generate_native_password((size_t)length,
        self.upper.state == NSControlStateValueOn, self.lower.state == NSControlStateValueOn,
        self.digits.state == NSControlStateValueOn, symbolsOn ? symbols.UTF8String : NULL,
        [symbols lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
        self.pronounceable.state == NSControlStateValueOn, buffer, sizeof(buffer));
    NSString *value = [NSString stringWithUTF8String:buffer];
    memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
    self.preview.stringValue = level ? value : @"";
    if (level && symbolsOn && apply) self.appliedSymbols = symbols;
    BOOL pending = symbolsOn && ![self.symbolsField.stringValue isEqualToString:self.appliedSymbols];
    self.message.stringValue = level ? (pending ? @"Select Refresh to apply your changes." : @"") : value;
    self.message.textColor = level ? NSColor.secondaryLabelColor : NSColor.systemRedColor;
    self.usePassword.enabled = level != 0;
    self.strength.frame = NSMakeRect(0, 0, self.meter.bounds.size.width * level / 3, 3);
    NSColor *colors[] = {NSColor.clearColor, NSColor.systemRedColor, NSColor.systemOrangeColor, NSColor.systemGreenColor};
    self.strength.layer.backgroundColor = colors[level].CGColor;
    NSString *levels[] = {@"Unavailable", @"Weak", @"Medium", @"Strong"};
    [self.meter setAccessibilityValue:levels[level]];
}

- (void)changed:(id)sender { [self generateApplyingSymbols:NO]; }
- (void)refresh:(id)sender { [self generateApplyingSymbols:YES]; }
- (void)cancel:(id)sender { [self finish:1]; }
- (void)use:(id)sender { if (self.usePassword.enabled) [self finish:2]; }

- (void)controlTextDidChange:(NSNotification *)notification {
    if (self.usePassword.enabled) {
        self.message.stringValue = [self.symbolsField.stringValue isEqualToString:self.appliedSymbols]
            ? @"" : @"Select Refresh to apply your changes.";
    }
}

- (void)finish:(int)outcome {
    self.outcome = outcome;
    self.result = outcome == 2 ? self.preview.stringValue : nil;
    self.preview.stringValue = @"";
    if (self.activityMonitor) {
        [NSEvent removeMonitor:self.activityMonitor];
        self.activityMonitor = nil;
    }
    NSWindow *parent = self.panel.sheetParent;
    if (parent) [parent endSheet:self.panel];
    [self.panel orderOut:nil];
}
@end

static SifraPasswordPanel *passwordPanel;

bool sifra_password_panel_open(const char *defaultSymbols, void *ownerView, bool mono) {
    NSWindow *parent = ((__bridge NSView *)ownerView).window;
    if (!parent || parent.attachedSheet) return false;
    if (!passwordPanel) {
        passwordPanel = [[SifraPasswordPanel alloc] initWithSymbols:[NSString stringWithUTF8String:defaultSymbols]];
    }
    [passwordPanel applyTypography:mono];
    passwordPanel.outcome = 0;
    passwordPanel.activity = false;
    [passwordPanel changed:nil];
    passwordPanel.activityMonitor = [NSEvent addLocalMonitorForEventsMatchingMask:
        NSEventMaskKeyDown | NSEventMaskLeftMouseDown | NSEventMaskLeftMouseDragged | NSEventMaskScrollWheel
        handler:^NSEvent *(NSEvent *event) {
            if (event.window == passwordPanel.panel) passwordPanel.activity = YES;
            return event;
        }];
    [parent beginSheet:passwordPanel.panel completionHandler:nil];
    return true;
}

int sifra_password_panel_poll(char *output, size_t capacity, bool *activity) {
    *activity = passwordPanel.activity;
    passwordPanel.activity = NO;
    int outcome = passwordPanel.outcome;
    if (outcome == 2 && ![passwordPanel.result getCString:output maxLength:capacity encoding:NSUTF8StringEncoding]) {
        outcome = 1;
    }
    if (outcome) {
        passwordPanel.outcome = 0;
        passwordPanel.result = nil;
    }
    return outcome;
}

void sifra_password_panel_close(void) {
    [passwordPanel finish:0];
}
