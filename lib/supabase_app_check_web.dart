import 'package:flutter_web_plugins/flutter_web_plugins.dart';

/// The web entry of the plugin, so Flutter and pub.dev list the web.
///
/// It registers nothing: on the web, `TurnstileProvider` calls Cloudflare's
/// script from Dart, with no platform channel.
class SupabaseAppCheckWeb {
  /// Called by Flutter's generated web plugin registrant.
  static void registerWith(Registrar registrar) {}
}
