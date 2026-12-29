import 'package:material_ui/material_ui.dart';
import 'package:supabase_app_check/supabase_app_check.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

// From --dart-define; see README.md.
const supabaseUrl = String.fromEnvironment('SUPABASE_URL');
const supabaseKey = String.fromEnvironment('SUPABASE_ANON_KEY');
// Android only. Left null when missing, so initialize() throws on Android.
const cloudProjectNumber = bool.hasEnvironment('CLOUD_PROJECT_NUMBER')
    ? int.fromEnvironment('CLOUD_PROJECT_NUMBER')
    : null;
// Web only.
const turnstileSiteKey = bool.hasEnvironment('TURNSTILE_SITE_KEY')
    ? String.fromEnvironment('TURNSTILE_SITE_KEY')
    : null;
// Emulators, simulators and tool/demo.sh. Never in a build you ship.
const debugToken = String.fromEnvironment('APP_CHECK_DEBUG_TOKEN');

Future<void> main() async {
  if (supabaseUrl.isEmpty || supabaseKey.isEmpty) {
    throw StateError(
      'Run with --dart-define=SUPABASE_URL=... and '
      '--dart-define=SUPABASE_ANON_KEY=...; see README.md.',
    );
  }
  WidgetsFlutterBinding.ensureInitialized();
  final appCheck = SupabaseAppCheck.initialize(
    url: supabaseUrl,
    publishableKey: supabaseKey,
    cloudProjectNumber: cloudProjectNumber,
    turnstileSiteKey: turnstileSiteKey,
    provider: debugToken.isEmpty ? null : DebugProvider(debugToken),
  );
  await Supabase.initialize(
    url: supabaseUrl,
    publishableKey: supabaseKey,
    httpClient: appCheck,
  );
  runApp(
    MaterialApp(
      title: 'supabase_app_check',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(colorSchemeSeed: const Color(0xFF2DD4BF)),
      darkTheme: ThemeData(
        colorSchemeSeed: const Color(0xFF2DD4BF),
        brightness: Brightness.dark,
      ),
      home: NotesPage(appCheck),
    ),
  );
}

/// The same query on `notes`, whose RLS policy requires a valid App Check
/// token, from a client without one and from the app's.
class NotesPage extends StatelessWidget {
  const NotesPage(this.appCheck, {super.key});

  final SupabaseAppCheck appCheck;

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text("from('notes').select()")),
    body: ListView(
      padding: const EdgeInsets.all(16),
      children: [
        QueryCard(
          title: 'A script with your anon key',
          client: SupabaseClient(supabaseUrl, supabaseKey),
          token: () async => null,
        ),
        const SizedBox(height: 16),
        QueryCard(
          title: 'Your app, with SupabaseAppCheck',
          client: Supabase.instance.client,
          token: appCheck.getToken,
        ),
      ],
    ),
  );
}

class QueryCard extends StatefulWidget {
  const QueryCard({
    required this.title,
    required this.client,
    required this.token,
    super.key,
  });

  final String title;
  final SupabaseClient client;
  final Future<String?> Function() token;

  @override
  State<QueryCard> createState() => _QueryCardState();
}

class _QueryCardState extends State<QueryCard> {
  Future<(String?, List<Map<String, dynamic>>)>? _result;

  Future<(String?, List<Map<String, dynamic>>)> _run() async {
    final rows = await widget.client.from('notes').select('text');
    return (await widget.token(), rows);
  }

  @override
  Widget build(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: 12,
        children: [
          Text(widget.title, style: Theme.of(context).textTheme.titleLarge),
          FilledButton(
            onPressed: () => setState(() => _result = _run()),
            child: const Text('Read notes'),
          ),
          FutureBuilder(
            future: _result,
            builder: (context, snapshot) => Text(switch (snapshot) {
              AsyncSnapshot(connectionState: ConnectionState.none) => '\n',
              AsyncSnapshot(connectionState: ConnectionState.waiting) =>
                'Loading...\n',
              AsyncSnapshot(:final error?) => 'Error: $error',
              // Only the start: the rest would let whoever sees it in.
              AsyncSnapshot(data: (final token, final rows)?) =>
                'x-app-check: ${token == null ? 'none' : '${token.substring(0, 6)}...'}\n'
                    'rows: ${rows.isEmpty ? 'none' : rows.map((row) => row['text']).join(', ')}',
              _ => '',
            }, style: Theme.of(context).textTheme.bodyLarge),
          ),
        ],
      ),
    ),
  );
}
