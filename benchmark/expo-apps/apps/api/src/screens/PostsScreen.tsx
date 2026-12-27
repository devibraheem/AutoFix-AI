import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import type { NativeStackScreenProps } from '@react-navigation/native-stack';
import { staleLabel } from '../cacheLabel';
import { HttpError, TimeoutError, UnauthorizedError, fetchPosts } from '../http';
import { mergeResults } from '../merge';
import { ParseError, type Post } from '../parse';
import type { RootParams } from '../routes';

type Props = NativeStackScreenProps<RootParams, 'Posts'>;
type Status = 'loading' | 'ok' | 'error' | 'session_expired';

function describe(e: unknown): string {
  if (e instanceof TimeoutError) return 'The request timed out. Check your connection and try again.';
  if (e instanceof HttpError) return `The server returned an error (${e.status}). Please try again.`;
  if (e instanceof ParseError) return 'The server sent an unexpected response.';
  return 'Could not reach the server.';
}

export default function PostsScreen({ navigation }: Props) {
  const [status, setStatus] = useState<Status>('loading');
  const [posts, setPosts] = useState<Post[]>([]);
  const [message, setMessage] = useState('');
  const hasData = useRef(false);

  const load = useCallback(async () => {
    setStatus('loading');
    try {
      const next = await fetchPosts();
      setPosts((prev) => mergeResults(prev, next));
      hasData.current = true;
      setStatus('ok');
    } catch (e) {
      if (e instanceof UnauthorizedError) {
        setStatus('session_expired');
        return;
      }
      setMessage(describe(e));
      setStatus('error');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const stale = status === 'error' && hasData.current;
  const label = staleLabel(stale);

  return (
    <View style={styles.container}>
      <Pressable testID="posts-refresh" accessibilityRole="button" style={styles.refresh} onPress={() => void load()}>
        <Text style={styles.refreshText}>Refresh</Text>
      </Pressable>

      {status === 'loading' ? <ActivityIndicator testID="posts-loading" accessibilityLabel="Loading posts" size="large" /> : null}

      {status === 'session_expired' ? (
        <View testID="posts-session-expired">
          <Text style={styles.error}>Your session expired. Please sign in again.</Text>
          <Pressable testID="posts-signin" accessibilityRole="button" style={styles.refresh} onPress={() => navigation.navigate('SignIn')}>
            <Text style={styles.refreshText}>Sign in</Text>
          </Pressable>
        </View>
      ) : null}

      {status === 'error' ? (
        <View>
          <Text testID="posts-error" style={styles.error}>{message}</Text>
          <Pressable testID="posts-retry" accessibilityRole="button" style={styles.refresh} onPress={() => void load()}>
            <Text style={styles.refreshText}>Retry</Text>
          </Pressable>
        </View>
      ) : null}

      {label ? <Text testID="posts-stale-label" style={styles.stale}>{label}</Text> : null}

      {(status === 'ok' || stale) && posts.length === 0 ? <Text testID="posts-empty">No posts yet</Text> : null}
      {(status === 'ok' || stale) && posts.length > 0 ? (
        <ScrollView testID="posts-list">
          {posts.map((p, i) => (
            <View key={`${p.id}-${i}`} testID={`post-item-${i}`} style={styles.post}>
              <Text style={styles.title}>{p.title}</Text>
              <Text style={styles.body}>{p.body}</Text>
            </View>
          ))}
        </ScrollView>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 16, backgroundColor: '#FFFFFF' },
  refresh: { height: 48, borderRadius: 6, backgroundColor: '#BE123C', alignItems: 'center', justifyContent: 'center', marginVertical: 8, paddingHorizontal: 16 },
  refreshText: { color: '#FFFFFF', fontWeight: '600', fontSize: 16 },
  error: { color: '#B00020', fontSize: 16, marginVertical: 8 },
  stale: { color: '#92400E', fontSize: 14, marginVertical: 4 },
  post: { borderBottomWidth: 1, borderBottomColor: '#E5E7EB', paddingVertical: 12 },
  title: { fontSize: 16, fontWeight: '600', color: '#1A1A1A' },
  body: { fontSize: 14, color: '#4B5563', marginTop: 4 },
});
