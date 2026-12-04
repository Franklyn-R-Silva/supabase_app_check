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

Future<void> main() async {
  if (supabaseUrl.isEmpty || supabaseKey.isEmpty) {
    throw StateError(
      'Run with --dart-define=SUPABASE_URL=... and '
      '--dart-define=SUPABASE_ANON_KEY=...; see README.md.',
    );
  }
  WidgetsFlutterBinding.ensureInitialized();
  await Supabase.initialize(
    url: supabaseUrl,
    publishableKey: supabaseKey,
    httpClient: SupabaseAppCheck.initialize(
      url: supabaseUrl,
      publishableKey: supabaseKey,
      cloudProjectNumber: cloudProjectNumber,
    ),
  );
  final notes = Supabase.instance.client.from('notes').select('text');
  runApp(MaterialApp(home: NotesPage(notes)));
}

/// The rows of `notes`, whose RLS policy requires a valid App Check token.
class NotesPage extends StatelessWidget {
  const NotesPage(this.notes, {super.key});

  final Future<List<Map<String, dynamic>>> notes;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('supabase_app_check')),
      body: FutureBuilder(
        future: notes,
        builder: (context, snapshot) => Center(
          child: Text(switch (snapshot) {
            AsyncSnapshot(:final error?) => 'Error: $error',
            AsyncSnapshot(data: final rows?) when rows.isEmpty =>
              'No rows: the request had no valid App Check token.',
            AsyncSnapshot(data: final rows?) =>
              rows.map((row) => row['text']).join('\n'),
            _ => 'Loading...',
          }),
        ),
      ),
    );
  }
}
