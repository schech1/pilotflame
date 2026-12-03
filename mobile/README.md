# Pilotflame app

Flutter app for iOS (Android builds but lacks the hardware key integration).
See the [main README](../README.md) for architecture, security model and build steps.

```sh
flutter pub get
cp ios/Flutter/Local.xcconfig.example ios/Flutter/Local.xcconfig   # set your Apple team ID
flutter test
```
